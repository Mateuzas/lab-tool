"""Scope guard decision logic (CONTRACTS §3.1, §3.2, §3.4). Pure Python, stdlib only.

No mitmproxy import here: the addon (guard_addon.py), bounty-ctl, bounty-run and the Mac-side
`host/bounty program use` all use this module, and its unit tests run on the Mac's python3 (3.9)
and the container's. Everything fails closed: a profile that does not parse is refused whole.
"""

import ipaddress
import json
import posixpath
import re

try:  # py3
    from urllib.parse import unquote, urlsplit
except ImportError:  # pragma: no cover
    raise

REASONS = ("no-profile", "host-mismatch", "out-of-scope", "not-in-scope", "internal-address",
           "rate-limited", "automation-forbidden")

DEFAULT_RPS = 2.0          # rules.rate_limit_rps == null (CONTRACTS §3.1 step 6)
MAX_WAIT_S = 10.0          # wait up to 10 s for a token, then rate-limited
BROWSE_RPS = 20.0          # approved browse-only hosts (CDNs, login): their own, looser bucket
HUMAN_BURST = 20           # a page load fires dozens of requests at once; average stays at the program's rps
HUMAN_MAX_WAIT_S = 60.0    # your browser waits minutes for an answer: queue its bursts at the rps, don't refuse (BE-41)
READ_METHODS = ("GET", "HEAD", "OPTIONS")
# Sec-Fetch-Dest values of a page's subresources that pass as category asset (§3.6). Not document,
# iframe, empty (fetch/XHR) or workers: those carry the page's logic and go through `program browse`.
ASSET_DESTS = ("script", "style", "image", "font", "audio", "video", "track", "manifest")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
DEFAULT_RECON_RPS = 2.0
MISSING_UA = "kali-lab"
ACTOR_HEADER = "X-Bounty-Actor"
GUARD_HEADER = "X-Bounty-Guard"
ACTOR_RE = re.compile(r"^(human|claude|tool:[a-z0-9][a-z0-9._+-]{0,39})$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._@+-]{1,64}$")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}$")
PLACEHOLDER_RE = re.compile(r"\{[^{}]*\}|<[^<>]*>")

# Placeholders, compared after lower-casing and dropping spaces, '-' and '_' (CONTRACTS §3.1 step 7).
PH_USERNAME = ("{username}", "<username>")
PH_USERAGENT = ("{useragent}", "<useragent>")

# Internal ranges (step 5): private, loopback, link-local (incl. 169.254.169.254 metadata), CGNAT,
# plus "this network", multicast and reserved, which are never a public web target either.
_INTERNAL_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")]
_INTERNAL_V6 = [ipaddress.ip_network(n) for n in (
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8")]
INTERNAL_RANGES = [str(n) for n in _INTERNAL_V4 + _INTERNAL_V6]


class PolicyError(Exception):
    """A profile, template or config that cannot be enforced. exit_code: 4 parse/template, 2 username."""

    def __init__(self, message, exit_code=4):
        Exception.__init__(self, message)
        self.message = message
        self.exit_code = exit_code


# ---------------------------------------------------------------- hosts and addresses

def norm_host(host):
    """Lower case, no trailing dot, no brackets, IDNA (punycode) form; IPs in canonical form.
    Returns '' for something that is not a usable host."""
    if host is None:
        return ""
    h = str(host).strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    h = h.rstrip(".").lower()
    if not h:
        return ""
    ip = parse_ip(h)
    if ip is not None:
        return str(ip)
    try:
        h = h.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        pass
    return h


def split_host_port(value):
    """'host:443' / '[::1]:443' / 'host' -> (host, port or None)."""
    v = (value or "").strip()
    if v.startswith("["):
        end = v.find("]")
        if end > 0:
            rest = v[end + 1:]
            port = rest[1:] if rest.startswith(":") else ""
            return v[1:end], int(port) if port.isdigit() else None
    if v.count(":") == 1:
        h, p = v.split(":")
        return h, int(p) if p.isdigit() else None
    return v, None


def parse_ip(text):
    try:
        return ipaddress.ip_address(str(text).strip().strip("[]"))
    except ValueError:
        return None


def is_internal(ip):
    """True for addresses that are never a public target (step 5)."""
    ip = parse_ip(ip) if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ip
    if ip is None:
        return True
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return is_internal(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            return is_internal(ip.sixtofour)
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return is_internal(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        return any(ip in n for n in _INTERNAL_V6)
    return any(ip in n for n in _INTERNAL_V4)


def is_ip_literal(host):
    return parse_ip(host) is not None


# shortcut: a few common multi-part public suffixes, not the full Public Suffix List (no dependency).
# A suffix missing here makes registrable_domain return the suffix itself ("com.ar"), which groups
# more hosts with the program (refused), never fewer. Add one when a program's scope uses it.
MULTI_SUFFIXES = frozenset((
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.jp", "ne.jp", "or.jp", "ac.jp",
    "co.nz", "org.nz", "net.nz", "com.br", "net.br", "org.br", "co.in", "net.in", "org.in",
    "co.za", "org.za", "com.tr", "com.mx", "com.cn", "net.cn", "org.cn", "com.hk", "com.sg",
    "com.tw", "co.kr", "or.kr", "co.il", "com.ar", "com.co", "com.pl", "co.id", "com.my",
    "com.ph", "com.vn", "com.ua", "co.th", "com.sa", "com.eg", "com.ng", "co.ke"))


def registrable_domain(host):
    """'login.Acme.co.uk.' -> 'acme.co.uk': the last two labels, three under a MULTI_SUFFIXES
    suffix. IP literals and single labels come back as they are (normalised)."""
    h = norm_host(host)
    if not h or is_ip_literal(h):
        return h
    labels = h.split(".")
    n = 3 if ".".join(labels[-2:]) in MULTI_SUFFIXES else 2
    return ".".join(labels[-n:])


# ---------------------------------------------------------------- paths

def _path_variants(raw_path):
    """Paths a server might act on for raw_path: query dropped, percent-decoded zero to three
    times, backslashes as slashes, repeated slashes collapsed, dot segments resolved."""
    p = (raw_path or "/").split("#", 1)[0].split("?", 1)[0] or "/"
    out = set()
    cur = p
    for _ in range(4):
        c = re.sub(r"/{2,}", "/", cur.replace("\\", "/"))
        if not c.startswith("/"):
            c = "/" + c
        out.add(posixpath.normpath(c).replace("//", "/"))
        dec = unquote(cur)
        if dec == cur:
            break
        cur = dec
    return out


def path_matches(prefix, raw_path, out=False, anywhere=False):
    """Path-prefix match on segment boundaries: /paper matches /paper and /paper/x, not /paperclip.
    In-scope (out=False): every decoded form must match, case-sensitive, so /paper/%2e%2e/admin
    does not count as /paper. Out-of-scope (out=True): any form matching, ignoring case, is enough;
    a prefix ending in '*' (/paper*) also covers /paperclip, and anywhere finds /paper deeper in the path."""
    pre = (prefix or "").split("?", 1)[0]
    if not pre.startswith("/"):
        pre = "/" + pre
    base = pre.rstrip("/")
    if not base:
        return True
    variants = _path_variants(raw_path)

    def m(v):
        a, b = v + "/", base[:-1] if out and base.endswith("*") else base + "/"
        if out:
            a, b = a.lower(), b.lower()
        return b in a if anywhere else a.startswith(b)
    return any(m(v) for v in variants) if out else all(m(v) for v in variants)


# ---------------------------------------------------------------- scope entries

class Entry(object):
    """One enforceable scope entry. kind: wildcard | domain | url | cidr | glob."""

    __slots__ = ("kind", "host", "path", "scheme", "port", "network", "source")

    def __init__(self, kind, host="", path="", scheme="", port=None, network=None, source=""):
        self.kind = kind
        self.host = host
        self.path = path
        self.scheme = scheme
        self.port = port
        self.network = network
        self.source = source

    def __repr__(self):
        return "Entry(%s %s)" % (self.kind, self.source)


def _host_pattern_matches(pattern, host, out):
    """pattern is '*.example.com', a glob (out only) or an exact host."""
    if pattern.startswith("*.") and "*" not in pattern[2:]:
        base = pattern[2:]
        if host.endswith("." + base):
            return True
        return out and host == base   # out-of-scope wildcards also cover the apex (safer)
    if "*" in pattern:
        if not out:
            return False
        rx = "^" + ".*".join(re.escape(p) for p in pattern.split("*")) + "$"
        return re.match(rx, host) is not None
    return host == pattern


def _parse_url_value(value, out=False):
    """'https://Host:8443/path' or 'host/path' -> (scheme, host, port, path). Host keeps a '*'.
    A path wildcard names a prefix (BE-39): 'x.com/*' is the whole host, 'x.com/api/*' is /api/.
    In scope only a trailing '*' goes (a '*' inside the path stays literal: matches nothing, fails
    closed); out of scope the path is cut at its first '*' (excludes more, never less: 'x.com/api*'
    keeps the star, so /api-v2 is excluded too)."""
    v = value.strip()
    if "://" not in v:
        v = "//" + v
    try:
        parts = urlsplit(v)   # raises on '[': read as an IPv6 address ("api.x[-sandbox].com")
        port = parts.port
    except ValueError as e:
        raise PolicyError("bad url scope entry %r (%s)" % (value, e))
    host = (parts.hostname or "").rstrip(".")
    if "*" not in host:
        host = norm_host(host)
    path = parts.path or ""
    if out:
        head, star, _ = path.partition("*")
        path = head if head.endswith("/") else head + star
    elif path.endswith("*"):
        path = path[:-1]
    return parts.scheme.lower(), host, port, path


def compile_entry(e, out):
    """dict from program.json -> Entry, or None when the type is not enforceable (shown only)."""
    if not isinstance(e, dict):
        raise PolicyError("scope entry is not an object: %r" % (e,))
    typ = e.get("type")
    val = e.get("value")
    if not isinstance(typ, str) or not isinstance(val, str):
        raise PolicyError("scope entry without string type/value: %r" % (e,))
    typ = typ.lower()
    v = val.strip()
    if not v:
        return None
    if typ in ("cidr", "ip"):
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise PolicyError("bad %s scope entry %r" % (typ, val))
        return Entry("cidr", network=net, source=val)
    if typ == "domain" and ("/" in v or ":" in v.strip("[]")) and not is_ip_literal(v):
        typ = "url"   # a domain value that carries a scheme, port or path is really a url
    if typ == "wildcard":
        h = v.lower().rstrip(".")
        if "://" in h or "/" in h or ":" in h:
            scheme, host, port, path = _parse_url_value(v, out)
            if path.strip("/") or (port is not None and not out):
                # 'x.com/api/*', '*.x.com:8443': limited to that path/port, like a url entry (BE-39). Out of
                # scope only a path limits it (BE-50): a port alone still excludes the whole host
                return compile_entry({"type": "url", "value": v}, out)
            h = host
        if h.startswith("*.") and "*" not in h[2:] and HOSTNAME_RE.match(h[2:]):
            return Entry("wildcard", host=h, source=val)
        if out and "*" in h:
            return Entry("glob", host=h, source=val)
        if "*" not in h and HOSTNAME_RE.match(h):
            return Entry("domain", host=h, source=val)   # "wildcard" without a star: exact host
        return None   # e.g. "*acme*" in scope.in: not enforceable, so it allows nothing
    if typ == "domain":
        h = norm_host(v)
        if "*" in h:
            return compile_entry({"type": "wildcard", "value": v}, out)
        if is_ip_literal(h) or HOSTNAME_RE.match(h):
            return Entry("domain", host=h, source=val)
        raise PolicyError("bad domain scope entry %r" % val)
    if typ == "url":
        scheme, host, port, path = _parse_url_value(v, out)
        if not host:
            raise PolicyError("url scope entry without host %r" % val)
        if scheme and scheme not in ("http", "https") and not out:   # 'wss://' out: the path is excluded
            return None
        if "*" in host:
            if host.startswith("*.") and "*" not in host[2:]:
                pass
            elif not out:
                return None
        elif not (is_ip_literal(host) or HOSTNAME_RE.match(host)):
            raise PolicyError("bad url scope entry %r" % val)
        return Entry("url", host=host, path=path, scheme=scheme, port=port, source=val)
    if typ == "other" and out:
        # Out-of-scope "other" entries that are really a hostname (Dropbox: replay.dropbox.com style)
        # are enforced; anything else (app names) is shown only.
        h = v.lower().rstrip(".")
        if h.startswith("*.") and HOSTNAME_RE.match(h[2:]):
            return Entry("wildcard", host=h, source=val)
        if HOSTNAME_RE.match(h):
            return Entry("domain", host=h, source=val)
    return None


def entry_matches_host(entry, host, out):
    """Host-level match (CONNECT / before the path is known)."""
    if entry.kind == "cidr":
        ip = parse_ip(host)
        return ip is not None and ip.version == entry.network.version and ip in entry.network
    if entry.kind in ("wildcard", "glob"):
        return _host_pattern_matches(entry.host, host, out)
    if entry.kind in ("domain", "url"):
        return _host_pattern_matches(entry.host, host, out)
    return False


def entry_matches(entry, host, scheme, port, path, out):
    """Full match once the request line is known."""
    if not entry_matches_host(entry, host, out):
        return False
    if entry.kind != "url":
        return True
    if not out:
        if entry.scheme and scheme and entry.scheme != scheme:
            return False
        if entry.port is not None and port is not None and entry.port != port:
            return False
    # a '*' touching the path ('*/p2p/*', 'api.*/p2p/*') may stand for 'host/v1': that path at any depth
    return path_matches(entry.path, path, out=out, anywhere=out and entry.host.endswith("*"))


def entry_whole_host(entry):
    """An out-of-scope entry that excludes the whole host (no path part)."""
    return entry.kind != "url" or not entry.path or entry.path == "/"


def entry_any_host(entry):
    """'*/p2p/*' out of scope: puts no host and no organisation out of scope by itself (BE-50)."""
    return entry.host == "*" and not entry_whole_host(entry)


def approved_additions(overlay):
    """browse.json "scope" (BE-39, CONTRACTS §2.2): the in-scope entries you approved, as
    {"type","value"}. Only exact hostnames as domain/url entries; anything else is dropped (an
    unreadable approval is simply not approved, never wider)."""
    adds = overlay.get("scope") if isinstance(overlay, dict) else None
    out = []
    for h, a in (adds.items() if isinstance(adds, dict) else ()):
        e = a.get("entry") if isinstance(a, dict) and a.get("status") == "approved" else None
        if not isinstance(e, dict) or e.get("type") not in ("domain", "url") or not isinstance(e.get("value"), str):
            continue
        try:
            x = compile_entry(e, False)
        except PolicyError:
            continue
        if x is not None and x.host == norm_host(h) and _HOSTNAME.match(x.host) and not is_ip_literal(x.host):
            out.append({"type": e["type"], "value": e["value"]})
    return out


# What servers read differently ('..', ';', '\\', '//', double encoding, non-ASCII): never part of an exception.
_ODD_PATH = re.compile(r"[^ -~]|[;\\%#?*]|//|/\.{1,2}(/|$)")


def exceptions(profile):
    """browse.json "exceptions" (BE-53, CONTRACTS §2.3): [("host/path" you opened, its record)]."""
    d = (profile.get("browse") or {}).get("exceptions")
    return sorted((u, r) for u, r in d.items() if isinstance(r, dict)) if isinstance(d, dict) else []


def compile_exception(url, rec, outs):
    """The url Entry an exception opens inside the scope.out entry rec["of"], or PolicyError with the reason
    it doesn't apply (then it opens nothing). Tied to the note you read: if the program changes the entry or
    its note, the exclusion is whole again. Only for a path exclusion of one host, only deeper than it."""
    hits = [e for e in outs if isinstance(e, dict) and rec.get("of") and e.get("value") == rec["of"]]
    if not hits or any((e.get("description") or "") != rec.get("note") for e in hits):
        raise PolicyError("the program changed or removed this exclusion or its note")
    if not rec["note"].strip():
        raise PolicyError("the exclusion has no note that would allow it")
    x = compile_entry({"type": "url", "value": url}, False)
    for e in hits:
        o = compile_entry(e, True)
        if o is None or entry_whole_host(o) or "*" in o.host:
            raise PolicyError("only an exclusion of a path on one host can have an exception")
        base = o.path.rstrip("*/") + "/"
        if (x is None or x.host != o.host or x.port is not None or _ODD_PATH.search(url)
                or not x.path.startswith(base) or not x.path[len(base):].strip("/")):
            raise PolicyError("not a plain path below %s%s" % (o.host, base))
    return x


def in_entries(profile):
    """What the guard enforces as in scope: scope.in plus the approved additions."""
    return list((profile.get("scope") or {}).get("in") or []) + approved_additions(profile.get("browse"))


def named_hosts(entries):
    """In-scope entries -> (wildcard bases for crt.sh, [(exact host, start URL or None)]), read with
    compile_entry so recon sees every form the guard does: '*.x.com', 'x.com', 'x.com/*',
    'https://x.com:8443/api/*' (a path or port still names the host; the guard keeps the limit)."""
    bases, hosts = [], []
    for e in entries:
        try:
            x = compile_entry(e, False)
        except PolicyError:
            continue
        if x is None or x.kind == "cidr":
            continue
        if x.host.startswith("*.") and "*" not in x.host[2:]:
            if x.host[2:] not in bases:
                bases.append(x.host[2:])
        elif "*" not in x.host and x.host not in [h for h, _ in hosts]:
            start = None
            if x.kind == "url":
                start = "%s://%s%s%s" % (x.scheme or "https", x.host, ":%d" % x.port if x.port else "", x.path or "/")
            hosts.append((x.host, start))
    return bases, hosts


def read_profile(program_dir):
    """program.json with browse.json attached as profile["browse"], the way bounty-ctl hands it to
    the guard, so tools see the approved additions too. Raises OSError/ValueError for program.json."""
    with open(program_dir + "/program.json", encoding="utf-8") as f:
        profile = json.load(f)
    try:
        with open(program_dir + "/browse.json", encoding="utf-8") as f:
            overlay = json.load(f)
    except (OSError, ValueError):
        overlay = {}
    if isinstance(profile, dict):
        profile["browse"] = overlay if isinstance(overlay, dict) else {}
    return profile


# ---------------------------------------------------------------- templates (step 7)

def _ph_key(token):
    return re.sub(r"[\s_-]+", "", token.lower())


def template_placeholders(template):
    return PLACEHOLDER_RE.findall(template or "")


def check_template(template, what):
    """Raise PolicyError(exit 4) for an unknown placeholder. Returns (needs_username, has_ua_slot)."""
    needs_user = has_ua = False
    for tok in template_placeholders(template):
        k = _ph_key(tok)
        if k in PH_USERNAME:
            needs_user = True
        elif k in PH_USERAGENT:
            if what != "user_agent":
                raise PolicyError("%s template %r: %s only makes sense in user_agent" % (what, template, tok))
            has_ua = True
        else:
            raise PolicyError("%s template %r has an unknown placeholder %s" % (what, template, tok))
    return needs_user, has_ua


def fill_template(template, username, original_ua=None):
    def sub(m):
        k = _ph_key(m.group(0))
        if k in PH_USERNAME:
            return username
        if k in PH_USERAGENT:
            return original_ua if original_ua else MISSING_UA
        raise PolicyError("unknown placeholder %s" % m.group(0))
    return PLACEHOLDER_RE.sub(sub, template)


def _safe_header_value(v):
    return not any(c in v for c in "\r\n\x00")


class Identification(object):
    """Program identification: one request header and/or a User-Agent template (step 7)."""

    def __init__(self, rules, username):
        self.header_name = None
        self.header_template = None
        self.ua_template = None
        self.needs_username = False
        rh = rules.get("request_header")
        ua = rules.get("user_agent")
        if rh is not None:
            if not isinstance(rh, str) or ":" not in rh:
                raise PolicyError("request_header template %r is not 'Name: value'" % (rh,))
            name, value = rh.split(":", 1)
            name, value = name.strip(), value.strip()
            if not HEADER_NAME_RE.match(name) or not value:
                raise PolicyError("request_header template %r is not 'Name: value'" % (rh,))
            if name.lower() in ("host", "user-agent", ACTOR_HEADER.lower(), "content-length",
                                "transfer-encoding", "connection"):
                raise PolicyError("request_header template sets %s, which the guard does not allow" % name)
            nu, _ = check_template(value, "request_header")
            self.needs_username |= nu
            self.header_name, self.header_template = name, value
        if ua is not None:
            if not isinstance(ua, str) or not ua.strip():
                raise PolicyError("user_agent template %r is empty" % (ua,))
            nu, _ = check_template(ua, "user_agent")
            self.needs_username |= nu
            self.ua_template = ua.strip()
        if self.needs_username:
            if not username:
                raise PolicyError("the profile's identification needs INTIGRITI_USERNAME, which is not set",
                                  exit_code=2)
            if not USERNAME_RE.match(username):
                raise PolicyError("INTIGRITI_USERNAME has characters that cannot go in a header",
                                  exit_code=2)
        self.username = username or ""
        for t in (self.header_template, self.ua_template):
            if t is not None and not _safe_header_value(fill_template(t, self.username, "x")):
                raise PolicyError("identification template produces an invalid header")

    def headers(self, original_ua):
        """{name: value} to set (replacing any existing header of that name)."""
        out = {}
        if self.header_name:
            out[self.header_name] = fill_template(self.header_template, self.username)
        if self.ua_template:
            ua = original_ua if original_ua and _safe_header_value(original_ua) else None
            out["User-Agent"] = fill_template(self.ua_template, self.username, ua)
        return out

    def describe(self):
        return {"request_header": self.header_name, "user_agent": self.ua_template is not None}


# ---------------------------------------------------------------- recon sources (§3.4)

def compile_recon(cfg):
    """{"hosts": [...], "rate_limit_rps": 2, "egress_ip_url": "..."} -> normalised dict. Exact hosts."""
    if cfg is None:
        cfg = {}
    if not isinstance(cfg, dict):
        raise PolicyError("recon-sources.json is not an object")
    hosts = cfg.get("hosts", [])
    if not isinstance(hosts, list):
        raise PolicyError("recon-sources.json: hosts is not a list")
    out = []
    for h in hosts:
        if not isinstance(h, str):
            raise PolicyError("recon-sources.json: host %r is not a string" % (h,))
        n = norm_host(h)
        if "*" in h or not (HOSTNAME_RE.match(n) or is_ip_literal(n)):
            raise PolicyError("recon-sources.json: %r is not an exact host" % h)
        out.append(n)
    rps = cfg.get("rate_limit_rps", DEFAULT_RECON_RPS)
    if isinstance(rps, bool) or not isinstance(rps, (int, float)) or rps <= 0:
        raise PolicyError("recon-sources.json: rate_limit_rps must be > 0")
    url = cfg.get("egress_ip_url")
    if url is not None:
        if not isinstance(url, str) or not url.startswith("https://"):
            raise PolicyError("recon-sources.json: egress_ip_url must be an https URL")
        if norm_host(urlsplit(url).hostname) not in out:
            raise PolicyError("recon-sources.json: egress_ip_url host is not in hosts")
    return {"hosts": sorted(set(out)), "rate_limit_rps": float(rps), "egress_ip_url": url}


# ---------------------------------------------------------------- the policy

class Policy(object):
    """A compiled, validated program profile plus recon sources."""

    def __init__(self, profile, username=None, recon=None, handle=None):
        if not isinstance(profile, dict):
            raise PolicyError("program.json is not an object")
        h = profile.get("handle")
        if not isinstance(h, str) or not HANDLE_RE.match(h):
            raise PolicyError("program.json has no valid handle")
        if handle is not None and h != handle:
            raise PolicyError("program.json handle %r does not match the active handle %r" % (h, handle))
        self.handle = h
        scope = profile.get("scope")
        rules = profile.get("rules")
        if not isinstance(scope, dict) or not isinstance(rules, dict):
            raise PolicyError("%s has no scope/rules (detail: %s); run programs sync after joining"
                              % (h, profile.get("detail")))
        ins, outs = scope.get("in"), scope.get("out")
        if not isinstance(ins, list) or not isinstance(outs, list):
            raise PolicyError("%s: scope.in/scope.out are not lists" % h)
        ins = ins + approved_additions(profile.get("browse"))   # entries you approved (BE-39)
        self.scope_in = [x for x in (compile_entry(e, False) for e in ins) if x is not None]
        self.scope_out = [x for x in (compile_entry(e, True) for e in outs) if x is not None]
        if not self.scope_in:
            raise PolicyError("%s has no enforceable in-scope web entry" % h)
        self.exceptions = {}   # scope.out value -> the url entries you opened inside it (BE-53)
        for url, rec in exceptions(profile):
            try:
                x = compile_exception(url, rec, outs)
                self.exceptions.setdefault(rec["of"].strip(), []).append(x)
            except PolicyError:
                continue   # the exclusion stays whole; `program scope` says why
        rps = rules.get("rate_limit_rps")
        if rps is None:
            self.rps = DEFAULT_RPS
            self.automation = True
        elif isinstance(rps, bool) or not isinstance(rps, (int, float)) or rps < 0:
            raise PolicyError("%s: rate_limit_rps %r is not a number >= 0" % (h, rps))
        elif rps == 0:
            self.rps = DEFAULT_RPS   # human traffic still gets the default limit
            self.automation = False
        else:
            self.rps = float(rps)
            self.automation = True
        if rules.get("automation") == "forbidden":
            self.automation = False
        # your choice (BE-77): only scanners are banned, Claude's single commands stay. Never with a rate of 0.
        self.claude_single = rules.get("claude_single") is True and rps != 0
        self.ai_forbidden = rules.get("ai_use") == "forbidden"
        self.rules_rps = rps
        self.ident = Identification(rules, username)
        self.recon = compile_recon(recon)
        self.listed_networks = [e.network for e in self.scope_in if e.kind == "cidr"]
        self.out_networks = [e.network for e in self.scope_out if e.kind == "cidr"]
        self.browse = compile_browse(profile.get("browse"))
        # §3.7 "same organisation": every host the scope names, in or out. scope.in is read the way
        # scope.out is, so hostnames under "other" and globs like "*acme*" count too (if unsure, same org).
        self.org_globs, self.org_domains = [], set()
        for e in ([x for x in (compile_entry(e, True) for e in ins) if x is not None]
                  + [e for e in self.scope_out if not entry_any_host(e)]):
            base = e.host[2:] if e.host.startswith("*.") else e.host
            if e.kind == "glob" or "*" in base:
                self.org_globs.append(e)
            elif base and not is_ip_literal(base):
                self.org_domains.add(registrable_domain(base))

    # -- host level (CONNECT, server connect) -------------------------------------------
    def host_decision(self, host):
        """(reason or None, category) using only the host. category: target | recon-source."""
        h = norm_host(host)
        if not h:
            return "host-mismatch", "target"
        for e in self.scope_out:
            if entry_whole_host(e) and entry_matches_host(e, h, True):
                return "out-of-scope", "target"
        if h in self.recon["hosts"]:
            return None, "recon-source"
        for e in self.scope_in:
            if entry_matches_host(e, h, False):
                return None, "target"
        if h in self.browse:
            return None, "browse"
        return "not-in-scope", "target"

    # -- request level (steps 2-4) -------------------------------------------------------
    def _excepted(self, entry, host, path):
        """An exception opens this path in this exclusion. Read strictly: every decoded form below it,
        case-sensitive, and nothing servers read differently."""
        plain = not _ODD_PATH.search(unquote((path or "").split("?", 1)[0]))
        return plain and any(host == x.host and path_matches(x.path, path) for x in self.exceptions.get(entry.source.strip(), ()))

    def scope_decision(self, host, scheme, port, path):
        h = norm_host(host)
        for e in self.scope_out:
            if entry_matches(e, h, scheme, port, path, True) and not self._excepted(e, h, path):
                return "out-of-scope", "target"
        if h in self.recon["hosts"]:
            return None, "recon-source"
        for e in self.scope_in:
            if entry_matches(e, h, scheme, port, path, False):
                return None, "target"
        return "not-in-scope", "target"

    def url_in_scope(self, url):
        """Whether the scope covers this URL now, whatever its flow was logged as when it was made."""
        p = urlsplit(url)
        return self.scope_decision(p.hostname or "", p.scheme, p.port or (443 if p.scheme == "https" else 80),
                                   p.path or "/") == (None, "target")

    def url_readable(self, url):
        """Whether tools and Claude may read a copy your browser already loaded (BE-55): in scope now, or on
        a host you approved for your own browsing. Never a reason to send: they stay refused there (§3.5)."""
        try:
            p = urlsplit(url)
            reason, _ = self.scope_decision(p.hostname or "", p.scheme, p.port or (443 if p.scheme == "https" else 80),
                                            p.path or "/")
        except ValueError:
            return False    # e.g. "https://host:${port}/" found in a script
        return self.url_in_scope(url) or (reason != "out-of-scope" and self.browse_decision(p.hostname, "GET", "human") is None)

    # -- step 5 ----------------------------------------------------------------------------
    def address_decision(self, ips):
        """Resolved addresses of an allowed host -> reason or None."""
        if not ips:
            return None
        for raw in ips:
            ip = parse_ip(raw)
            if ip is None:
                return "internal-address"
            if any(ip.version == n.version and ip in n for n in self.out_networks):
                return "out-of-scope"
            if is_internal(ip) and not any(ip.version == n.version and ip in n for n in self.listed_networks):
                return "internal-address"
        return None

    # -- step 6 (automation part) -----------------------------------------------------------
    def actor_decision(self, actor):
        if actor == "human":
            return None
        if not self.automation and not (actor == "claude" and self.claude_single):
            return "automation-forbidden"
        if actor == "claude" and self.ai_forbidden:
            return "automation-forbidden"
        return None

    def browse_decision(self, host, method, actor):
        """CONTRACTS §3.5: None when an approved browse-only host may be used by this request.
        Only the human actor, only hosts the program doesn't put out of scope, and only read
        methods unless the host was approved for any method."""
        h = norm_host(host)
        mode = self.browse.get(h)
        if mode is None:
            return "not-in-scope"
        for e in self.scope_out:
            if entry_matches_host(e, h, True) and not entry_any_host(e):   # scope_decision checked its path
                return "out-of-scope"
        if actor != "human":
            return "browse-human-only"
        if mode != "any" and (method or "").upper() not in READ_METHODS:
            return "browse-read-only"
        return None

    def asset_decision(self, method, actor, fetch_dest, referer):
        """CONTRACTS §3.6: None when a not-in-scope request is a static asset the human's browser
        loads for a page that is itself in scope or an approved browse host. The caller has
        already checked scope_out for the asset itself. Any failure keeps `not-in-scope`."""
        if actor != "human" or (method or "").upper() not in ("GET", "HEAD"):
            return "not-in-scope"
        if (fetch_dest or "").strip().lower() not in ASSET_DESTS:
            return "not-in-scope"
        try:
            ref = urlsplit((referer or "").strip())
            port = ref.port
        except ValueError:
            return "not-in-scope"
        scheme, host = ref.scheme.lower(), norm_host(ref.hostname)
        if scheme not in ("http", "https") or not host:
            return "not-in-scope"
        reason, category = self.scope_decision(host, scheme, port, ref.path or "/")
        if reason is None and category == "target":
            return None
        if reason == "not-in-scope" and self.browse_decision(host, "GET", actor) is None:
            return None
        return "not-in-scope"

    def third_party(self, host):
        """CONTRACTS §3.7: True when a host that isn't in scope belongs to no organisation in the
        program's scope (its registrable domain matches no scope host's), so the human's browser
        may use it. IP literals never qualify: there is no telling whose they are."""
        h = norm_host(host)
        if not h or is_ip_literal(h) or registrable_domain(h) in self.org_domains:
            return False
        return not any(entry_matches_host(e, h, True) for e in self.org_globs)

    def describe(self):
        return {"program": self.handle, "rate_limit_rps": self.rules_rps, "effective_rps": self.rps,
                "browse_hosts": len(self.browse),
                "automation": "allowed" if self.automation else "no-scanners" if self.claude_single else "forbidden",
                "ai_use_forbidden": self.ai_forbidden, "identification": self.ident.describe(),
                "scope_in": len(self.scope_in), "scope_out": len(self.scope_out),
                "exceptions": sorted(x.host + x.path for xs in self.exceptions.values() for x in xs),
                "listed_networks": [str(n) for n in self.listed_networks],
                "recon_sources": len(self.recon["hosts"])}


def compile_browse(raw):
    """{"hosts": {host: {"methods": "read"|"any"}}} -> {host: "read"|"any"}; anything malformed is
    dropped (never widens: an unreadable entry just isn't approved)."""
    out = {}
    hosts = (raw or {}).get("hosts") if isinstance(raw, dict) else None
    if not isinstance(hosts, dict):
        return out
    for h, v in hosts.items():
        h = norm_host(h) if isinstance(h, str) else ""
        if not _HOSTNAME.match(h) or is_ip_literal(h):
            continue
        out[h] = "any" if isinstance(v, dict) and v.get("methods") == "any" else "read"
    return out


# ---------------------------------------------------------------- host agreement and actors

def host_mismatch(authority, sni, host_header, tls):
    """CONTRACTS §3.1: CONNECT target (or absolute-URL authority), TLS SNI and Host must agree.
    Returns the agreed host, or None on mismatch. A TLS connection without SNI is accepted only
    when the target is an IP literal (clients send no SNI for IPs)."""
    a = norm_host(authority)
    hh = norm_host(split_host_port(host_header)[0]) if host_header else ""
    if not a or not hh or a != hh:
        return None
    if tls:
        s = norm_host(sni) if sni else ""
        if not s:
            return a if is_ip_literal(a) else None
        if s != a:
            return None
    return a


def actor_for(port_actor, header_value):
    """port_actor: the actor of the listener the client used ('human' on 8080, 'claude' on 8082).
    On the claude port the header cannot change the actor. Elsewhere a valid header wins; an
    invalid one counts as an unknown tool (never as human)."""
    if port_actor == "claude":
        return "claude"
    if header_value is None:
        return port_actor
    v = header_value.strip().lower()
    return v if ACTOR_RE.match(v) else "tool:unknown"


# ---------------------------------------------------------------- bounty-run --as (BE-43)
AS_MARK_RE = re.compile(r"^as:([ab]):([0-9a-f]{32})$")


def as_marker(header_value):
    """(account letter, grant id) from the claude port's X-Bounty-Actor `as:<a|b>:<id>`, else None."""
    m = AS_MARK_RE.match((header_value or "").strip())
    return (m.group(1), m.group(2)) if m else None


def as_label(who, write):
    return "claude as %s%s" % (who, " write" if write else "")


def as_decision(grant, method, upgrade=False):
    """Refusal reason for a bounty-run --as request or None: the grant of a running bounty-run, a
    session to inject, no protocol upgrade (its frames would skip redaction), and only
    GET/HEAD/OPTIONS unless that run has --write."""
    if not grant:
        return "as-no-grant"
    if not grant.get("headers"):
        return "as-no-session"
    if upgrade:
        return "as-upgrade"
    if not grant.get("write") and (method or "").upper() not in ("GET", "HEAD", "OPTIONS"):
        return "as-write"
    return None


# ---------------------------------------------------------------- the decision (no I/O)

class Decision(object):
    __slots__ = ("allowed", "reason", "category", "host")

    def __init__(self, allowed, reason, category, host):
        self.allowed, self.reason, self.category, self.host = allowed, reason, category, host

    def __repr__(self):
        return "Decision(%s, %s, %s)" % ("allowed" if self.allowed else "refused", self.reason, self.category)


def decide(policy, authority, sni, host_header, tls, scheme, port, path, actor, ips=None, method=None,
           fetch_dest=None, referer=None):
    """Steps 0-6a of CONTRACTS §3.1 (everything except waiting for a rate-limit token).
    ips: resolved addresses of the host (None = not resolved, skip step 5). A host that is not in
    scope may still pass as an approved browse-only host (§3.5: human, read methods by default) or
    as a page asset (§3.6: fetch_dest = Sec-Fetch-Dest, referer = Referer or else Origin), and a
    human's request to an unrelated third party passes as category third-party (§3.7)."""
    host = host_mismatch(authority, sni, host_header, tls)
    if host is None:
        return Decision(False, "host-mismatch", "target", norm_host(authority))
    if policy is None:
        return Decision(False, "no-profile", "target", host)
    reason, category = policy.scope_decision(host, scheme, port, path)
    if reason == "not-in-scope" and host in policy.browse:
        reason = policy.browse_decision(host, method, actor)
        category = "browse"
    elif reason == "not-in-scope" and not any(entry_matches_host(e, host, False) for e in policy.scope_in):
        # A host in scope only under some paths keeps its other paths refused, assets or not.
        reason = policy.asset_decision(method, actor, fetch_dest, referer)
        category = "target" if reason else "asset"
    # browse-read-only too: approving a third-party host must not make it stricter than not approving it.
    if reason in ("not-in-scope", "browse-read-only") and actor == "human" and policy.third_party(host):
        reason, category = None, "third-party"
    if reason:
        return Decision(False, reason, category, host)
    if ips is not None:
        reason = policy.address_decision(ips)
        if reason:
            return Decision(False, reason, category, host)
    if category == "target":
        reason = policy.actor_decision(actor)
        if reason:
            return Decision(False, reason, category, host)
    return Decision(True, None, category, host)


def refusal_body(reason, detail="", text=None, sent_by=""):
    """sent_by: the host whose redirect led your browser to the refused one (`detail`), BE-75."""
    text = text or {
        "no-profile": "no active program profile (host/bounty program use <handle>)",
        "host-mismatch": "CONNECT target, TLS SNI and Host header disagree",
        "out-of-scope": "host or path is out of scope for the active program",
        "not-in-scope": "host or path is not in the active program's scope",
        "internal-address": "host resolves to an internal address the profile does not list",
        "rate-limited": "rate limit: no token within 10 s",
        "automation-forbidden": "automated tools, or Claude, are not allowed for this program",
        "browse-human-only": "this host is approved for your own browsing only, not for tools or Claude",
        "browse-read-only": "this host is approved for browsing (GET/HEAD/OPTIONS) only",
        "as-no-grant": "not from a running bounty-run --as command",
        "as-write": "bounty-run --as sends only GET/HEAD/OPTIONS; add --write to that command for a state-changing test",
        "as-upgrade": "bounty-run --as does not upgrade connections (WebSocket)",
    }.get(reason, reason)
    why = {"out-of-scope": "this program excludes", "not-in-scope": "is not in this program's scope"}.get(reason)
    return ("bounty-guard REFUSED (%s): this response is from the scope guard, not the target\n%s%s\n%s"
            % (reason, text, (" (" + detail + ")") if detail else "",
               "%s sent you on to %s, which %s. If you wanted to log in, open the login address directly.\n"
               % (sent_by, detail, why) if sent_by and why else ""))



def error_body(reason, detail=""):
    """Body of a response the guard itself makes because the target could not be reached (§3.2)."""
    return ("bounty-guard ERROR (%s): this response is from the scope guard, not the target\n%s\n"
            % (reason, detail or "the target was not reached"))


def guard_error_reason(msg):
    """dns | tls | connect | upstream for a mitmproxy flow error the client gets a guard-made answer
    for; None for client-side ends (the client went away, nothing is sent to it)."""
    m = str(msg or "").lower()
    if "client disconnected" in m or "killed" in m:
        return None
    if "connection: dns" in m or "no checked address" in m or "name or service" in m or "getaddrinfo" in m:
        return "dns"
    if re.search(r"tls|ssl|certificate", m):
        return "tls"
    if re.search(r"\bconnect|refused|unreachable|timed out|timeout|no route|errno", m):
        return "connect"
    return "upstream"

# ---------------------------------------------------------------- rate limit

class RateLimiter(object):
    """Token bucket of `burst` tokens refilled at rps (GCRA). burst 1 is strict spacing: request
    n may start at earliest previous_slot + 1/rps. FIFO: each caller reserves the next slot. A
    slot further away than max_wait is not reserved and the caller is refused (rate-limited)."""

    def __init__(self, rps, max_wait=MAX_WAIT_S, burst=1):
        self.interval = 1.0 / float(rps)
        self.max_wait = max_wait
        self.tolerance = (burst - 1) * self.interval   # how far next_slot may run ahead of now
        self.next_slot = 0.0

    def reserve(self, now, max_wait=None):
        """Seconds to wait before sending, or None when refused. max_wait overrides the bucket's."""
        wait = max(now, self.next_slot - self.tolerance) - now
        if wait > (self.max_wait if max_wait is None else max_wait):
            return None
        self.next_slot = max(now, self.next_slot) + self.interval
        return wait
