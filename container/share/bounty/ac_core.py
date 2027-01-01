"""Two-account access-control check: the pure logic (CONTRACTS §13). Stdlib only.

bounty-ac (in kali-bounty) uses it to pick and rebuild requests and judge the answers; the Mac's
unit tests import it by path, like guard_policy.py. Nothing here touches the network or disk.
"""

import base64
import difflib
import json
import re
import urllib.parse

import redact_core

SAFE = ("GET", "HEAD", "OPTIONS")
STRONG_COOKIE = 16          # a cookie this long is a session credential, not a preference
# unless it is a time zone, equal in both browsers (BE-76). One different cookie doesn't clear a request: sites renew some.
# shortcut: only time zones, add the next constant cookie that makes one account's requests look like the other's
_ZONE = re.compile(r"[A-Z][a-z]+(?:(?:/|%2[Ff])[A-Z][a-z]+(?:[_-][A-Za-z][a-z]+)*)+")
SIMILAR = 0.95
COMPARE_BYTES = 64 * 1024
MAX_BODY = 1024 * 1024    # a JSON answer larger than this is not searched for tokens
HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "content-length", "accept-encoding"}
STATIC = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3)$", re.I)
SECRET_KEY = re.compile(r"(token|key|secret|sig|signature|session|sess|auth|code|password|pass|jwt|ticket)", re.I)
_HEADER = re.compile(r"^([A-Za-z0-9!#$%&'*+.^_`|~-]+):[ \t]*(.*?)[ \t]*$")
_IDS = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
                  r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                  r"|(?<![0-9])[0-9]{6,}(?![0-9])")
FLAGGED = ("leak", "same-as-a", "a-data", "wrote")
WRITES = ("POST", "PUT", "PATCH", "DELETE")
TINY = 8                    # an answer this short (stripped) says nothing about whose data it is
REPRESENTATION = ("return=representation", "count=exact")
# PostgREST's Content-Range has no unit ("0-24/100", "*/0"); an HTTP byte range says "bytes ...".
_JWT = re.compile(r"eyJ[\w-]*\.[\w-]+\.[\w-]*")
_PGRST_RANGE = re.compile(r"^\s*(\*|[0-9]+-[0-9]+)/(\*|[0-9]+)\s*$")


class SessionError(ValueError):
    pass


SESSION_NAMES = {"cookie", "authorization", "x-csrf-token", "x-xsrf-token"}
_X_TOKEN = re.compile(r"^x-[a-z0-9_-]*token$")          # X-Csrf-Token, X-Auth-Token, X-CSRFToken ...
_REQUEST_LINE = re.compile(r"^[A-Z]+ \S+ HTTP/[0-9.]+$")
_CURL = re.compile(r"^curl(\.exe)?(\s|$)", re.I)
_ANSI_ESC = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v"}
NOTHING = ("no session headers found (Cookie, Authorization, X-Csrf-Token, X-...-Token): paste header lines, "
           "a 'Copy as cURL' command or a raw request")
_LOGIN = re.compile(r"(log-?in|log-?on|sign-?in|sign_in|signon|/auth\b|/sso\b|oauth|/session/new|/account/new)", re.I)


def is_session_header(name):
    n = (name or "").lower()
    return n in SESSION_NAMES or bool(_X_TOKEN.match(n))


def keep_session(pairs):
    """Only the session headers of [[name, value], ...]: every Cookie merged into one (first), other
    names once (the last value wins), empty values dropped."""
    cookies, other = [], {}
    for name, value in pairs or []:
        value = (value or "").strip()
        if not value or not is_session_header(name):
            continue
        if name.lower() == "cookie":
            cookies.append(value.rstrip("; "))
        else:
            other[name.lower()] = [name, value]
    return ([["Cookie", "; ".join(cookies)]] if cookies else []) + list(other.values())


def _header_lines(text):
    """`Name: value` lines; a raw HTTP request's request line is skipped and its body (after the
    first blank line) ignored. Anything else (`:authority:` pseudo-headers, notes, URLs) is skipped."""
    pairs, raw, first = [], False, True
    for line in text.split("\n"):
        line = line.strip()
        if first and line:
            first = False
            if _REQUEST_LINE.match(line):
                raw = True
                continue
        if raw and not line and pairs:
            break
        if not line or line.startswith("#"):
            continue
        m = _HEADER.match(line)
        if m:
            pairs.append([m.group(1), m.group(2)])
    return pairs


def _shell_words(s):
    """Words of a cURL command line as bash ('..', "..", $'..', backslash) would split it; cmd's
    ^-escapes and line continuations (backslash, ^, backtick) are undone first by the caller."""
    words, cur, have, i, n = [], [], False, 0, len(s)
    while i < n:
        c = s[i]
        if c in " \t\n":
            if have:
                words.append("".join(cur))
                cur, have = [], False
            i += 1
            continue
        have = True
        if c == "\\" and i + 1 < n:
            cur.append(s[i + 1])
            i += 2
        elif c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise SessionError("the cURL command has an unclosed quote")
            cur.append(s[i + 1:j])
            i = j + 1
        elif c == "$" and s.startswith("'", i + 1):
            i += 2
            while i < n and s[i] != "'":
                if s[i] == "\\" and i + 1 < n:
                    e = s[i + 1]
                    m = re.match(r"x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})", s[i + 1:])
                    if m and (e in "xuU" or e.isdigit()):
                        cur.append(chr(int(next(g for g in m.groups() if g), 8 if m.group(4) else 16)))
                        i += 1 + m.end()
                        continue
                    cur.append(_ANSI_ESC.get(e, e))
                    i += 2
                else:
                    cur.append(s[i])
                    i += 1
            if i >= n:
                raise SessionError("the cURL command has an unclosed quote")
            i += 1
        elif c == '"':
            i += 1
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n and s[i + 1] in '"\\$`':
                    cur.append(s[i + 1])
                    i += 2
                else:
                    cur.append(s[i])
                    i += 1
            if i >= n:
                raise SessionError("the cURL command has an unclosed quote")
            i += 1
        else:
            cur.append(c)
            i += 1
    if have:
        words.append("".join(cur))
    return words


def _curl_headers(text):
    """-H / --header lines and -b / --cookie name=value pairs of a "Copy as cURL" command (bash,
    cmd or PowerShell style). A -b without `=` names a cookie file: skipped."""
    cmd = bool(re.search(r'(^|\s)\^"', text))
    text = re.sub(r"[\\^`][ \t]*\n", " ", text) if cmd else re.sub(r"[\\`][ \t]*\n", " ", text)
    if cmd:
        text = re.sub(r"\^(.)", r"\1", text, flags=re.S)
    words = _shell_words(text)
    pairs, i = [], 1
    while i < len(words):
        w, val, cookie = words[i], None, False
        if w in ("-H", "--header", "-b", "--cookie"):
            val, cookie = (words[i + 1] if i + 1 < len(words) else ""), w in ("-b", "--cookie")
            i += 1
        elif w.startswith(("--header=", "--cookie=")):
            val, cookie = w.split("=", 1)[1], w.startswith("--cookie=")
        elif w.startswith(("-H", "-b")) and len(w) > 2:
            val, cookie = w[2:], w.startswith("-b")
        i += 1
        if val is None:
            continue
        if cookie:
            if "=" in val:
                pairs.append(["Cookie", val])
            continue
        m = _HEADER.match(val.strip())
        if m:
            pairs.append([m.group(1), m.group(2)])
    return pairs


def parse_session(text):
    """A pasted session -> [[name, value], ...] with only session headers (Cookie, Authorization,
    X-Csrf-Token, X-Xsrf-Token, X-*-Token). Accepts `Name: value` lines, a "Copy as cURL" command
    (bash, cmd or PowerShell) or a raw HTTP request; everything else is dropped silently.
    SessionError only when nothing session-like is left. Messages never contain a value."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    pairs = _curl_headers(text.strip()) if _CURL.match(text.lstrip()) else _header_lines(text)
    out = keep_session(pairs)
    if not out:
        raise SessionError(NOTHING)
    return out


def shows(text, body):
    """True when `body` (bytes or str) shows `text` (an account's identifier) as a whole word, any
    case: "alice" isn't shown by "alicex", "alice-2", "alice+b@..." or "alice@..." (BE-58). An end of
    `text` that is no letter or digit itself ("@acme.test") may touch anything."""
    w = (text or "").strip().lower().encode("utf-8")
    b = (body.encode("utf-8", "replace") if isinstance(body, str) else body or b"").lower()
    if not w or w not in b:
        return False
    char = rb"[0-9a-z\x80-\xff]"
    before = rb"(?<!%s)(?<!%s[._+@-])" % (char, char) if re.match(char, w) else b""
    after = rb"(?![._+@%%\\-]?%s)" % char if re.match(char, w[-1:]) else b""   # % and \: an encoded + or @
    return bool(re.search(before + re.escape(w) + after, b))


def pick_session(flows, ident, others=()):
    """`ac session --from-flows` (CONTRACTS §13.1): of `flows` (dicts with "ts", "headers" = the
    request's [[name, value]...], "body" = the answer's bytes; any method), the newest whose answer
    `shows` `ident` and whose request carries session headers that aren't one of `others` (the other
    account's stored session); one whose token headers (Authorization, X-*-Token) carry a JWT sub
    beats a newer cookie-only one (BE-44: Clerk's /v1/client shows every account of the browser).
    -> (flow, session headers) or None."""
    best = None
    key = lambda b: (bool(_tokens(b[1])), b[0].get("ts") or "")
    for fl in flows:
        if not shows(ident, fl.get("body")):
            continue
        sess = keep_session(fl.get("headers"))
        if not sess or any(o and matches(o, fl.get("headers")) for o in others):
            continue
        if best is None or key((fl, sess)) > key(best):
            best = (fl, sess)
    return best


def claims(tok):
    """A JWT's payload with a non-empty string `sub` (no signature check), else None."""
    try:
        part = tok.split(".")[1]
        c = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return None
    return c if isinstance(c, dict) and isinstance(c.get("sub"), str) and c["sub"] else None


def jwt_subs(pairs):
    """`sub` claims of the JWTs in session header values: which account a short-lived token is for."""
    return {c["sub"] for _, value in pairs or [] for c in map(claims, _JWT.findall(value or "")) if c}


TOKEN_KEYS = {"jwt", "access_token", "id_token", "token"}
MAX_DEPTH = 32
MARGIN = 5                  # s: a token this close to its exp is not injected


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _json(body):
    try:
        return json.loads((body or b"")[:MAX_BODY].decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


def harvest(body):
    """BE-45: the JWTs (with a sub) a JSON answer carries at a `jwt` / `access_token` / `id_token` /
    `token` key, any depth up to MAX_DEPTH -> [{"jwt", "sub", "sid", "exp", "iat"}] (exp/iat None when absent)."""
    if b"eyJ" not in (body or b""):
        return []
    out = []

    def walk(o, d):
        if d > MAX_DEPTH:
            return
        for k, v in (o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()):
            c = claims(v) if isinstance(v, str) and str(k).lower() in TOKEN_KEYS and _JWT.fullmatch(v) else None
            if c:
                out.append({"jwt": v, "sub": c["sub"], "sid": c.get("sid"), "exp": _num(c.get("exp")), "iat": _num(c.get("iat"))})
            else:
                walk(v, d + 1)
    walk(_json(body), 0)
    return out


def bearer_hosts(flows, subs):
    """Hosts the account (`subs`) sent an `Authorization: Bearer <JWT>` to (BE-45 rule c)."""
    return {f.get("host") for f in flows for n, v in f.get("headers") or []
            if n.lower() == "authorization" and v[:7].lower() == "bearer " and jwt_subs([[n, v]]) & set(subs)}


def pick_token(tokens, subs, host, hosts, now, domain):
    """BE-45: the newest (iat, else flow ts) harvested token that (a) has an exp more than MARGIN s
    away, (b) is for one of `subs`, (c) goes to a host the account sent a Bearer to (`hosts`), or to
    one under the same registrable domain (`domain(h)`); host None = any, as long as there is one."""
    if not hosts or (host is not None and host not in hosts and domain(host) not in {domain(h) for h in hosts}):
        return None
    ok = [t for t in tokens if t.get("sub") in subs and (_num(t.get("exp")) or 0) > now + MARGIN]
    return max(ok, key=lambda t: (_num(t.get("iat")) or 0, t.get("ts") or ""), default=None)


def _kids(o):
    return list(o.values()) if isinstance(o, dict) else o if isinstance(o, list) else []


def _known(flows):
    """id -> sub for every JWT your requests and answers carry (its sub and its session id `sid`)."""
    out = {}
    for f in flows:
        toks = [c for _, v in f.get("headers") or [] for c in map(claims, _JWT.findall(v or "")) if c]
        for c in toks + harvest(f.get("body")):
            out.update({c["sub"]: c["sub"], **({c["sid"]: c["sub"]} if isinstance(c.get("sid"), str) else {})})
    return out


def _linked(o, want, known, d=0):
    """(o holds `want`, the subs linked to the innermost JSON object holding it): a JWT whose claims
    hold it, else any JWT, or any id equal to a known token's sub/sid, in that object."""
    if d > MAX_DEPTH:
        return False, set()
    if isinstance(o, str):
        c = claims(o) if _JWT.fullmatch(o) else None
        if c and shows(want, json.dumps(c)):
            return True, {c["sub"]}
        return shows(want, o), set()
    hit, subs = False, set()
    for k in _kids(o):
        h, s = _linked(k, want, known, d + 1)
        hit, subs = hit or h, subs | s
    if hit and not subs and isinstance(o, dict):
        subs = {known[v] for v in _strings(o) if v in known} | {c["sub"] for c in map(claims, _strings(o)) if c}
    return hit, subs


def _strings(o, d=0):
    if d > MAX_DEPTH:
        return []
    if isinstance(o, str) or _num(o) is not None:
        return [str(o)]
    return [s for k in _kids(o) for s in _strings(k, d + 1)]


def resolve_subs(flows, ident, others=()):
    """BE-45 `--identify` -> the account's JWT subs. The text may be a sub itself; else, of the
    flows whose answer shows it (not carrying `others`): the subs the answer's JSON links to it
    (_linked: covers a multi-session list holding both accounts), else the request's token headers'
    subs; only when no flow gives either, its cookies' JWT subs. Several subs: SessionError."""
    want = (ident or "").strip()
    known = _known(flows)
    if want in known.values():
        return {want}
    strong, weak = set(), set()
    for f in flows:
        body = f.get("body") or b""
        shown = shows(want, body)
        if not want or not (shown or b"eyJ" in body) or any(o and matches(o, f.get("headers")) for o in others):
            continue
        hit, s = _linked(_json(body), want, known)   # a JWT's claims may show it where the bytes don't
        if not (hit or shown):
            continue
        sess = keep_session(f.get("headers"))
        s = s or jwt_subs(_tokens(sess))
        strong |= s
        weak |= set() if s else jwt_subs(sess)
    subs = strong or weak
    if len(subs) > 1:
        raise SessionError("'%s' matches %d different users (JWT subs) in your requests: use a more specific "
                           "identifier (one only this account's pages show) or its user id" % (want, len(subs)))
    return subs


def _tokens(sess):
    """The non-cookie session headers that carry a JWT with a sub (Authorization, X-*-Token)."""
    return [p for p in sess if p[0].lower() != "cookie" and jwt_subs([p])]


def flow_subs(sess):
    """Which account a request is for: its token headers' JWT subs, else its cookies' (one browser
    can hold both accounts' Clerk cookies, so a token header beats a cookie)."""
    return jwt_subs(_tokens(sess)) or jwt_subs(sess)


def _cookies(pairs, keep):
    """`pairs`' merged Cookie with only the cookies keep(name, value) accepts ('' when none)."""
    jar = cookie_pairs("; ".join(v for n, v in pairs or [] if n.lower() == "cookie"))
    return "; ".join("%s=%s" % kv for kv in jar.items() if keep(*kv))


def distinct(other, mine, jwts=False):
    """The part of the other account's session that tells it apart from `mine`: cookies and headers
    both carry with the same value (Clerk's shared __client, a consent cookie, an app-wide token) and,
    unless `jwts`, JWT cookies (their sub decides) dropped."""
    shared = cookie_pairs(_cookies(mine, lambda k, v: True))
    c = _cookies(other, lambda k, v: shared.get(k) != v and (jwts or not jwt_subs([[k, v]])))
    return ([["Cookie", c]] if c else []) + [p for p in other or [] if p[0].lower() != "cookie" and list(p) not in (mine or [])]


def common(flows, ident, other_ident):
    """BE-58: the session parts that can't tell two accounts apart, for one set for the first time
    -> [[name, value], ...] (none: []). Proof: the same GET URL answered a request with only `ident`
    and others with only `other_ident`, so what it shares with those isn't the login. The other
    account's own page may once have shown only `ident` there: of such requests the one sharing least
    is this account's, and a value it carries differently (the login) is never counted as shared."""
    seen, best = {}, None
    for f in flows if ident and other_ident else ():
        mine = shows(ident, f.get("body"))
        if f.get("method") == "GET" and mine != shows(other_ident, f.get("body")):
            parts = {(n, k): v for n, val in keep_session(f.get("headers"))
                     for k, v in (cookie_pairs(val) if n == "Cookie" else {"": val}).items()}
            seen.setdefault(f.get("url"), ([], []))[mine].append(parts)
    for theirs, ours in seen.values():
        shared = [(y, {i for x in theirs for i in x.items() & y.items()}) for y in ours] if theirs else []
        if shared:
            y, least = min(shared, key=lambda s: len(s[1]))
            if best is None or len(least) < best[0]:
                best = len(least), {(n, v) for _, s in shared for n, v in s if y.get(n, v) == v}
    return [[n, "%s=%s" % (k, v) if k else v] for (n, k), v in best[1]] if best else []


def account_subs(flows, ident, stored, others=(), stored_subs=()):
    """(identified (flow, session) or None, subs) for one account: subs `ident` resolves to
    (resolve_subs), else the ones stored with it, else those of the identified request or its
    `stored` session."""
    best = pick_session(flows, ident, others) if ident else None
    subs = resolve_subs(flows, ident, others) if ident else set()
    return best, subs or set(stored_subs or ()) or flow_subs(best[1] if best else stored or [])


def as_session(flows, ident, stored, others=(), near=None, other_subs=(), stored_subs=(),
               other_ident=None):
    """bounty-run --as and `ac session --from-flows` (BE-43, BE-44): the session for this account
    from its newest flows -> (session, {header name: flow it came from}) or None. The account is the
    one whose answer shows `ident` (pick_session), else the `stored` session; its subs come from that
    request (flow_subs). The other account is told apart by its subs (`other_subs`) when it has any,
    else by its stored session (`others`, see distinct); with subs, a flow is used only when
    flow_subs is within them. Authorization / X-*-Token come from the newest flow whose tokens carry
    those subs (a token the browser refreshed, e.g. Clerk's 60 s JWT, possibly for another host), so
    a cookie-only session never wins over one; Cookie and the other session headers from the identified
    flow or a later one of the account, minus any cookie holding a JWT for another sub. An answer that shows `other_ident` too says
    nothing about whose cookies those are: only a request with JWT subs is used then (BE-58).
    `near(host)` (higher = closer to the command's target) ranks flows before their time. Without
    subs: the identified flow's session as it is.
    SessionError when the other account (`other_subs`) has the same sub."""
    both = lambda f: shows(ident, f.get("body")) and shows(other_ident, f.get("body"))
    kept = [f for f in flows if not any(o and matches(o, f.get("headers")) for o in others)
            and not (both(f) and not flow_subs(keep_session(f.get("headers"))))]
    # With the other account's subs the sub decides: one browser can hold both accounts' cookies.
    pool = flows if other_subs else kept
    best, subs = account_subs(pool, ident, stored, stored_subs=stored_subs)
    if subs & set(other_subs):
        raise SessionError("accounts A and B resolve to the same user (JWT sub): set each again with `ac session "
                           "a|b --from-flows --identify <its email>` after a page of that account loads with its own token")
    if not subs:
        best = account_subs(kept, ident, stored)[0]
        return (best[1], {n: best[0] for n, _ in best[1]}) if best else None
    since = (best[0].get("ts") or "") if best else ""
    rank = lambda f: (near(f.get("host")) if near else 0, f.get("ts") or "")
    tok = rest = None
    for f in pool:
        sess = keep_session(f.get("headers"))
        s = flow_subs(sess)
        if not s or not s <= subs:
            continue
        t = _tokens(sess)
        c = _cookies(sess, lambda k, v: jwt_subs([[k, v]]) <= subs)
        r = ([["Cookie", c]] if c else []) + [p for p in sess if p[0].lower() != "cookie" and p not in t]
        if t and (tok is None or rank(f) > rank(tok[0])):
            tok = (f, t)
        if r and (f.get("ts") or "") >= since and (rest is None or rank(f) > rank(rest[0])):
            rest = (f, r)
    got = {n.lower(): (n, v, f) for f, pairs in filter(None, (rest, tok)) for n, v in pairs}   # tok's names win
    return ([[n, v] for n, v, _ in got.values()], {n: f for n, _, f in got.values()}) if got else None


# Only names redact_core hides everywhere; after "Authorization: " the scheme the guard puts before the key (BE-67).
KEY_HEADER = re.compile(r"x-(api-key|[\w-]*(token|session))|authorization: (basic|bearer)", re.I | re.A)
_KEY_HOST = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")
_KEY_VALUE = re.compile(r"[\x21-\x7e]{8,4096}")      # 8: redact_core.scrub leaves shorter values alone


def parse_key(name, value, hosts, in_scope):
    """A test account's API key (BE-57) -> {"name", "value", "hosts"}. `hosts` are normalised names,
    in_scope(host) says whether the program covers one. For "Authorization: Basic" the value is two lines, ID and
    secret. SessionError messages never hold the value."""
    if not KEY_HEADER.fullmatch(name):
        raise SessionError("the header must be X-API-Key, X-...-Token, X-...-Session, Authorization: Bearer or "
                           "Authorization: Basic: those are hidden everywhere")
    if name.lower().endswith(" basic"):
        ident, _, secret = (p.strip() for p in value.partition("\n"))
        if not re.fullmatch(r"[\x21-\x39\x3b-\x7e]{1,256}", ident) or not _KEY_VALUE.fullmatch(secret):
            raise SessionError("give the ID on one line (no colon, no spaces) and the secret on the next "
                               "(8 to 4096 characters, no spaces)")
        value = base64.b64encode((ident + ":" + secret).encode()).decode()
    elif not _KEY_VALUE.fullmatch(value):
        raise SessionError("give only the key itself: one line, 8 to 4096 characters, no spaces")
    if not hosts:
        raise SessionError("name the exact hosts the key is for")
    for h in hosts:
        if not _KEY_HOST.fullmatch(h) or not in_scope(h):
            raise SessionError("%s is not a host in the program's approved scope (exact names, like api.example.com)" % h[:253])
    return {"name": name, "value": value, "hosts": sorted(set(hosts))}


def grant_key(grant, host, scheme):
    """The account's API key as the whole session of this request: only on its exact hosts, over https."""
    k = (grant or {}).get("key")
    if not k or scheme != "https" or host not in k["hosts"]:
        return None
    name, _, auth = k["name"].partition(": ")
    return [[name, (auth + " " + k["value"]).strip()]]


def session_values(session):
    """Every value an injected session could be echoed as: whole header values, an Authorization's
    credential without its scheme (Basic: also without its padding, and decoded), each cookie's value."""
    out = []
    for name, value in session or []:
        out.append(value)
        if name.lower() == "authorization":
            for cred in value.split(None, 1)[1:]:
                out.append(cred)
                if value[:6].lower() == "basic ":
                    try:
                        pair = base64.b64decode(cred).decode("utf-8", "surrogateescape")
                    except ValueError:
                        continue
                    out += [cred.rstrip("="), pair, pair.partition(":")[2]]
        elif name.lower() == "cookie":
            out += list(cookie_pairs(value).values())
    return out


def session_expired(a_status, status, location=None):
    """A replay's answer that says the session no longer works (CONTRACTS §13.3): 401, or a
    redirect to a login page, for a request whose recorded answer was 2xx."""
    if a_status is None or not 200 <= a_status < 300 or status is None:
        return False
    if status == 401:
        return True
    return 300 <= status < 400 and bool(_LOGIN.search(location or ""))


def cookie_pairs(value):
    out = {}
    for part in (value or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                out[k.strip()] = v.strip()
    return out


def _get_all(headers, name):
    n = name.lower()
    return [v for k, v in headers if k.lower() == n]


def matches(session, headers):
    """True when the request headers carry this session (CONTRACTS §13.2)."""
    req_cookies = {}
    for v in _get_all(headers, "cookie"):
        req_cookies.update(cookie_pairs(v))
    for name, value in session or []:
        if name.lower() == "cookie":
            for k, v in cookie_pairs(value).items():
                if len(v) >= STRONG_COOKIE and req_cookies.get(k) == v and not _ZONE.fullmatch(v):
                    return True
        elif value in _get_all(headers, name):
            return True
    return False


def told_apart(sess, other):
    """BE-76: whether `sess` shows it isn't the `other` account's: JWTs for other users, or a login of the same name with
    another value. On a host the other account has no stored login for (a shared login host) nothing does."""
    a, b = flow_subs(sess), flow_subs(other)
    if a and b:
        return not a & b
    jar = lambda s: {**cookie_pairs(_cookies(s, lambda k, v: len(v) >= STRONG_COOKIE and not _ZONE.fullmatch(v))),
                     **{n.lower() + ":": v for n, v in s or [] if n.lower() != "cookie"}}
    mine = jar(sess)
    return any(mine.get(k, v) != v for k, v in jar(other).items() if not re.search("[cx]srf", k, re.I))


def session_names(*sessions):
    return {name.lower() for s in sessions for name, _ in (s or [])}


def rewrite(headers, sessions, use):
    """Headers for a replay: hop-by-hop and every session header name removed, then `use`'s
    session headers added (use None = no session). Accept-Encoding is set to identity so the
    answer can be compared as text."""
    drop = HOP | session_names(*sessions)
    out = [[k, v] for k, v in headers if k.lower() not in drop and k.lower() != "x-bounty-actor"]
    for name, value in use or []:
        out.append([name, value])
    out.append(["Accept-Encoding", "identity"])
    return out


def is_safe(method):
    return (method or "").upper() in SAFE


def is_static(url):
    return bool(STATIC.search(urllib.parse.urlsplit(url or "").path))


def is_postgrest(url, a_resp_headers):
    """True when the request goes to a PostgREST table (CONTRACTS §13.3): the path has `/rest/v1/`
    (Supabase's mount), or A's recorded answer has `Server: postgrest...` or a unit-less
    PostgREST `Content-Range` (`0-0/*`, `*/3`). RPC calls (`/rpc/` right after the API root) are
    not tables: their body is the function's return value, not the written rows, so they're excluded."""
    path = urllib.parse.urlsplit(url or "").path
    if re.search(r"/rest/v1/rpc/", path) or re.search(r"/rpc/[^/]+/?$", path):
        return False
    if "/rest/v1/" in path:
        return True
    if any("postgrest" in v.lower() for v in _get_all(a_resp_headers or [], "server")):
        return True
    return any(_PGRST_RANGE.match(v) for v in _get_all(a_resp_headers or [], "content-range"))


def counts_rows(method, url, a_resp_headers):
    """A write to a PostgREST table: replay it asking for the changed rows back."""
    return (method or "").upper() in WRITES and is_postgrest(url, a_resp_headers)


def with_representation(headers):
    """One Prefer header: the request's own preferences kept, any return=/count= replaced by
    return=representation and count=exact. Only what comes back changes, not which rows."""
    keep, at = [], None
    out = []
    for k, v in headers:
        if k.lower() == "prefer":
            if at is None:
                at = len(out)
            for tok in v.split(","):
                t = tok.strip()
                if t and t.split("=", 1)[0].strip().lower() not in ("return", "count") and t not in keep:
                    keep.append(t)
            continue
        out.append([k, v])
    value = ", ".join(keep + list(REPRESENTATION))
    out.insert(len(out) if at is None else at, ["Prefer", value])
    return out


def count_rows(body, content_range=None):
    """Rows in a return=representation answer: a JSON array's length (an object = 1), else the
    total from Content-Range (`*/N`); None when it can't be told."""
    try:
        data = json.loads(_text(body)) if (body or b"").strip() else None
    except ValueError:
        data = None
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        return 1
    m = _PGRST_RANGE.match(content_range or "")
    if m and m.group(2) != "*":
        return int(m.group(2))
    return None


def tiny(body):
    return len(_text(body).strip()) <= TINY


def redact_url(url):
    """Query values of token-like keys, and the key of a hook address or a one-time link -> ***."""
    url = redact_core.once(redact_core.links(url or "", "***"), "***")
    p = urllib.parse.urlsplit(url)
    if not p.query:
        return url
    q = [(k, "***" if SECRET_KEY.search(k) else v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)]
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(q, safe="*"), p.fragment))


def _text(body):
    if isinstance(body, bytes):
        body = body[:COMPARE_BYTES].decode("utf-8", "replace")
    return (body or "")[:COMPARE_BYTES]


def similarity(a, b):
    a, b = _text(a), _text(b)
    if not a and not b:
        return 1.0
    return round(difflib.SequenceMatcher(None, a, b, autojunk=False).ratio(), 3)


def ids_in(text):
    return set(_IDS.findall(_text(text)))


def a_ids(a_body, url, body):
    """A's identifiers (emails, UUIDs, numbers of ≥ 6 digits) that are not in the URL and do appear in `body`."""
    in_url = urllib.parse.unquote(url or "")
    mine = {i for i in ids_in(a_body) if i not in in_url}
    found = ids_in(body)
    return len(mine & found)


def marker_hits(markers, body):
    t = _text(body)
    return sum(1 for m in markers or [] if m and m in t)


def verdict(a_status, status, sim, markers, aids, refused=None, rows=None, empty=False):
    """CONTRACTS §13.3. `rows`: rows a PostgREST write changed (None = not counted); `empty`:
    A's answer and this one are both ≤ TINY bytes."""
    if refused:
        return "refused"
    if status is None:
        return "error"
    if status in (401, 403, 404, 405) or 300 <= status < 400:
        return "blocked"
    if not (200 <= status < 300) and a_status is not None and 200 <= a_status < 300:
        return "blocked"
    if rows is not None:
        return "wrote" if rows > 0 else "no-effect"
    if markers:
        return "leak"
    if empty:
        return "inconclusive"
    if sim >= SIMILAR:
        return "same-as-a"
    if aids:
        return "a-data"
    return "differs"


def hint(b_verdict, none_verdict):
    b, n = b_verdict in FLAGGED, none_verdict in FLAGGED
    if b and n:
        return "public"
    if b:
        return "likely-broken-access"
    return "none"


def judge(a_status, a_body, url, markers, status, body, refused=None, count=False, content_range=None):
    """One variant -> the §13.3 record (no body kept). `count`: this was a PostgREST write replayed
    with Prefer: return=representation, so the answer lists the rows it changed."""
    got = status is not None and not refused
    sim = similarity(a_body, body) if got else 0.0
    m = marker_hits(markers, body) if got else 0
    ids = a_ids(a_body, url, body) if got else 0
    rows = count_rows(body, content_range) if got and count and 200 <= status < 300 else None
    empty = got and tiny(a_body) and tiny(body)
    v = verdict(a_status, status, sim, m, ids, refused, rows, empty)
    rec = {"status": status, "length": len(body or b""), "similarity": sim, "markers": m, "a_ids": ids, "verdict": v}
    if rows is not None:
        rec["rows"] = rows
    if v == "inconclusive":
        rec["reason"] = ("both answers are empty" if not _text(a_body).strip() and not _text(body).strip()
                         else "both answers are %d bytes or less" % TINY)
    if refused:
        rec["refused"] = refused
    return rec
