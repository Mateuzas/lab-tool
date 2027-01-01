"""Token/credential redaction shared by host/burp_redact_mcp.py (BE-35), the recon js flow-store
fallback (bounty-ac js-flows, BE-42) and the guard's bounty-run --as answers (BE-43). Stdlib only; behaviour pinned by tests/test_burp_redact.py."""

import html
import json
import re
from urllib.parse import quote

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
# BE-74, in addresses: signed and one-time values (also escaped), not a list's page token or a ticket's number
_LINK = re.compile(
    r"([?&]|&amp;|\\u0026|%3F|%26)"
    r"((?!next|page|cont|sync|skip)[\w-]{0,40}(?:sig|signature|token|auth_?key)|ticket(?!(?:=|%3D)\d+(?![\w%.~-])))"
    r"(=|%3D)(?!\[redacted|\*\*\*)([^&\s\"'#<>\\;,]+)", re.I)
# and a posting key in the path of a hook address: a random-looking part, not a UUID, a 24-digit hex id or a file name
_S = r"(?:\\?/|%2[Ff])"
_PATHKEY = re.compile(
    r"((?i:" + _S + _S + r"hooks?\.[\w.:-]+|" + _S + r"(?:integrations?|webhook\w*|hooks|incoming))"
    r"(?:" + _S + r"[\w.~@-]{1,100}){0,3}?" + _S + r")"
    r"(?![0-9a-fA-F]{8}-[0-9a-fA-F]{4}-|[0-9a-fA-F]{24}(?![\w-]))(?=[A-Za-z_-]*\d[\d_-]*[A-Za-z])"
    r"(?:(?=[\w-]*[a-z])(?=[\w-]*[A-Z])[\w-]{16,}|[a-z0-9]{16,})(?![\w-]|\.\w)")

# BE-78, in the path of an invitation, reset or other one-time link: 20+ random-looking characters (also signed: a.b.c, x--y),
# not a UUID, a 24-digit hex id, words, or the address of a script, style, picture or font
_ONCE = re.compile(
    r"((?i:" + _S + r"[\w.-]{0,40}?(?:invit|(?<!p)reset|confirm|verif|unsubscri|activat|join|magic[-_]?link)[\w.-]{0,40})"
    r"(?:" + _S + r"[\w.~@-]{1,100}){0,2}?" + _S + r")"
    r"(?=(?:[\w.~=-]|%3D){20})(?![0-9a-fA-F]{8}-[0-9a-fA-F]{4}-|[0-9a-fA-F]{24}(?![\w~=-]|%3D))"
    r"(?![^\s?#\"'<>]{0,300}\.(?:m?js|css|map|png|svg|jpe?g|gif|webp|ico|woff2?)(?!\w))"
    r"(?:(?=[\w.~=-]*?[a-z])(?=[\w.~=-]*?[A-Z])(?=[A-Za-z_.~=-]*\d[\d_.~=-]*[A-Za-z])"       # both cases, a digit before a letter
    r"|(?=[\w.~=-]*?(?=[A-Za-z]{0,15}\d)(?=\d{0,15}[A-Za-z])[A-Za-z0-9]{16}))"                # or 16 letters and digits in a row
    r"(?:[\w~=-]|%3D|\.(?=\w))+")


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


def links(text, mask=R):
    return _PATHKEY.sub(lambda m: m[1] + mask, _LINK.sub(lambda m: m[1] + m[2] + m[3] + mask, text))


def once(text, mask=R):
    """For what is kept or sent on (log, evidence, report). Not in `links`: Claude needs A's invitation to open it as B."""
    return _ONCE.sub(lambda m: m[1] + mask, text)


def redact_plain(text):
    text = _HEADER.sub(lambda m: m.group(1) + m.group(2) + ": " + R, text)
    text = _JSONKEY.sub(_jsonkey, text)
    text = _PARAM.sub(lambda m: m.group(1) + "=" + R, text)
    text = _CODE.sub(_code, text)
    return links(_JWT.sub("[redacted-jwt]", text))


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


def _written(m):
    """Regex for one character of a value (or a run of backslashes) as an answer may write it: / \\/ %2F \\u002f &#47;"""
    c, n = m[0][0], len(m[0])
    plain = r"\\{%d,%d}" % (n, 2 * n) if c == "\\" else r"\\?" + re.escape(c)
    coded = (quote(c, safe="", errors="surrogateescape"), "\\u%04x" % ord(c), "&#%d;" % ord(c), "&#x%x;" % ord(c), html.escape(c))
    return "(?i:%s|%s)" % (plain, "|".join("(?:%s){%d}" % (re.escape(x), n) for x in coded))


def scrub(text, values=()):
    """An answer to a bounty-run --as request (BE-43): every injected session value (8+ chars, so short
    ones don't mangle the text), also URL-, JSON- or HTML-escaped, replaced, then the usual redaction."""
    for v in sorted({v for v in values if len(v) >= 8}, key=len, reverse=True):
        # no escaping touches ASCII letters and digits, so the slower pattern runs only where the longest run of them is
        if max(re.findall(r"[A-Za-z0-9]+", v), key=len, default="") in text:
            text = re.sub(re.sub(r"\\+|[^A-Za-z0-9]", _written, v), R, text)
    return redact(text)
