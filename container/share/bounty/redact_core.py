"""Token/credential redaction shared by host/burp_redact_mcp.py (BE-35), the recon js flow-store
fallback (bounty-ac js-flows, BE-42) and the guard's bounty-run --as answers (BE-43). Stdlib only; behaviour pinned by tests/test_burp_redact.py."""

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


def scrub(text, values=()):
    """An answer to a bounty-run --as request (BE-43): every injected session value (8+ chars, so
    short ones don't mangle the text), also URL-encoded or with JSON's \\/, replaced, then the usual redaction."""
    forms = {f for v in values if len(v) >= 8 for f in (v, quote(v, safe=""), v.replace("/", "\\/"))}
    for v in sorted(forms, key=len, reverse=True):
        text = text.replace(v, R)
    return redact(text)
