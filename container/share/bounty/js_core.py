"""Pure logic of `recon js` (CONTRACTS §10.7, BE-38): no I/O beyond the source-tree writer.

Used by container/bin/bounty-js (in kali-bounty) and imported by path in bounty/tests.

  chunk_urls(runtime_url, js)   webpack chunk URLs from a runtime/entry bundle's chunk-filename
                                function (`X.u=…` in webpack 5, `return X.p+…` in webpack 4)
  module_urls(url, js)          ES-module / Vite / Module Federation script URLs: import/export
                                from, import("…"), new URL("…", import.meta.url), preload dep
                                arrays, remoteEntry.js; relative to url, bare packages skipped
  html_scripts(url, html)       <script src>, <link rel="modulepreload"> and the script URLs in a page's inline scripts
  source_map_ref(js, url)       ("url", abs) | ("data", bytes) | None from //# sourceMappingURL
  safe_rel(source)              a source-map path made safe to write under src/ (no .., no root)
  rebuild(smap, dest)           write sourcesContent under dest; returns the relative paths
  routes(text)                  path/route/API literals
  never_visited(routes, seen)   routes no visited path matches (":id", "${…}", "{id}" = any segment)
  sinks(text, name)             known DOM/JS sinks, with line and a short snippet
  clients(paths)                generated/internal API client folders in a rebuilt tree
  flow_body(url, ctype, body)   a body from the guard's flow store fit for js/ (redacted) or None
"""

import base64
import binascii
import json
import os
import posixpath
import re
import urllib.parse

import redact_core

_IDENT = r"[A-Za-z_$][\w$]*"
# webpack 5: `r.u=e=>…`, `r.u=function(e){return …}`; webpack 4: `function i(e){return c.p+…}`
_U_START = re.compile(r"\b" + _IDENT + r"\.u\s*=\s*(?:function\s*\(\s*(" + _IDENT + r")\s*\)\s*\{\s*return\b"
                      r"|\(?\s*(" + _IDENT + r")\s*\)?\s*=>\s*\{?\s*(?:return\b)?)")
_P_START = re.compile(r"function\s*" + _IDENT + r"?\s*\(\s*(" + _IDENT + r")\s*\)\s*\{\s*return\s+"
                      + _IDENT + r"\.p\s*\+")
_PUBLIC_PATH = re.compile(r"\b" + _IDENT + r"\.p\s*=\s*([\"'])([^\"']*)\1")
_STR = r"\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'"
_PAIR = re.compile(r"\s*(?:" + _STR + r"|(\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|(" + _IDENT + r"))\s*:\s*(?:"
                   + _STR + r"|(\d+))\s*([,}])")
_MAP_REF = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)")
_ID = object()   # the chunk id itself inside a filename expression


def _urls(base, refs):
    """refs as absolute http(s) URLs, each once; a broken one ("http://[") is left out."""
    out = []
    for ref in refs:
        try:
            u = urllib.parse.urljoin(base, ref)
            if urllib.parse.urlsplit(u).scheme in ("http", "https"):
                out.append(u)
        except ValueError:
            pass
    return list(dict.fromkeys(out))


def _key(raw, quoted):
    """Unquoted numeric keys are numbers: 8e3 -> "8000", 1.5e1 -> "15" (naive parsing lost these)."""
    if quoted:
        return raw
    try:
        f = float(raw)
    except ValueError:
        return raw
    return str(int(f)) if f.is_integer() else raw


def _object(js, i):
    """{k:v,…} at js[i] -> (dict, index after "}") or (None, i) when it is not a flat literal."""
    j = i + 1
    if js[j:j + 64].lstrip().startswith("}"):
        return {}, js.index("}", j) + 1
    out = {}
    while True:
        m = _PAIR.match(js, j)
        if not m:
            return None, i
        dq, sq, num, ident, vdq, vsq, vnum, sep = m.groups()
        raw = next(x for x in (dq, sq, num, ident) if x is not None)
        out[_key(raw, num is None and ident is None)] = next(x for x in (vdq, vsq, vnum) if x is not None)
        j = m.end()
        if sep == "}":
            return out, j


def _string(js, i):
    q, j = js[i], i + 1
    while j < len(js) and js[j] != q:
        j += 2 if js[j] == "\\" else 1
    return js[i + 1:j], j + 1


def _template(js, i, param):
    """`a${expr}b` -> parts. Nested braces inside ${} are balanced."""
    parts, j, lit = [], i + 1, ""
    while j < len(js) and js[j] != "`":
        if js.startswith("${", j):
            if lit:
                parts.append(lit)
                lit = ""
            depth, k = 1, j + 2
            while k < len(js) and depth:
                depth += {"{": 1, "}": -1}.get(js[k], 0)
                k += 1
            parts.extend(_expr(js[j + 2:k - 1], 0, param))
            j = k
        else:
            lit += js[j]
            j += 1
    if lit:
        parts.append(lit)
    return parts, j + 1


def _expr(js, i, param):
    """The concatenation that builds a chunk filename: strings, the id, {map}[id] (|| id)."""
    parts, n = [], len(js)
    pid = re.compile(re.escape(param) + r"(?![\w$])")
    lookup = re.compile(r"\s*\)?\s*\[\s*" + re.escape(param) + r"\s*\]")
    fallback = re.compile(r"\s*\|\|\s*" + re.escape(param) + r"(?![\w$])")
    while i < n:
        c = js[i]
        if c in " \t\r\n+()":
            i += 1
        elif c in "\"'":
            s, i = _string(js, i)
            parts.append(s)
        elif c == "`":
            more, i = _template(js, i, param)
            parts.extend(more)
        elif c == "{":
            obj, j = _object(js, i)
            m = lookup.match(js, j) if obj is not None else None
            if not m:
                break
            fb = fallback.match(js, m.end())
            i = fb.end() if fb else m.end()
            parts.append((obj, bool(fb)))
        elif pid.match(js, i):
            parts.append(_ID)
            i += len(param)
        else:
            break
    return parts


def _render(parts, cid):
    out = []
    for p in parts:
        if p is _ID:
            out.append(cid)
        elif isinstance(p, tuple):
            v = p[0].get(cid)
            if v is None and not p[1]:
                return None    # this map has no entry and no `|| id` fallback: not a chunk of this function
            out.append(cid if v is None else v)
        else:
            out.append(p)
    return "".join(out)


def chunk_names(js):
    """Every chunk filename the runtime's filename function(s) can build, sorted."""
    names = set()
    for rx in (_U_START, _P_START):
        for m in rx.finditer(js):
            param = next(g for g in m.groups() if g)
            parts = _expr(js, m.end(), param)
            maps = [p[0] for p in parts if isinstance(p, tuple)]
            if not maps:
                continue
            for cid in set().union(*maps):
                name = _render(parts, cid)
                if name and re.search(r"\.m?js(?:\?|$)", name):
                    names.add(name)
    return sorted(names)


def chunk_base(runtime_url, js, sample):
    """Where chunk filenames are relative to: the runtime's public path (`X.p="/static/"`), or for
    an automatic one the runtime's folder minus the filename's own folder (static/js/…)."""
    m = _PUBLIC_PATH.search(js)
    public = _urls(runtime_url, [m.group(2)]) if m and m.group(2) not in ("", "auto") else []
    if public:
        return public[0]
    base = urllib.parse.urljoin(runtime_url, "./")
    d = posixpath.dirname(sample)
    p = urllib.parse.urlsplit(base)
    if d and p.path.endswith("/" + d + "/"):
        return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path[:-len(d) - 1], "", ""))
    return base


def chunk_urls(runtime_url, js):
    names = chunk_names(js)
    if not names:
        return []
    return _urls(chunk_base(runtime_url, js, names[0]), names)


_JS = re.compile(r"\.m?js$", re.I)
_SPEC = r"[\"'`]([^\"'`\s$]+)[\"'`]"
_MODULE_REFS = (
    re.compile(r"(?<![\w$.])(?:import|export)\s*(?:(?!\s)(?:(?!\b(?:import|export)\b)[\w$\s{},*])*?\bfrom\s*)?" + _SPEC),   # static; stops at the next one
    re.compile(r"(?<![\w$.])(?:import|__federation_import)\s*\(\s*" + _SPEC + r"\s*\)"),  # dynamic
    re.compile(r"\bnew\s+URL\s*\(\s*" + _SPEC + r"\s*,\s*import\.meta\.url"),
    re.compile(r"[\"'`](?:[\w$-]+@)?([^\"'`\s@]*remoteEntry[\w.-]*\.m?js)[\"'`]"),       # federation remotes
)
# Vite preload deps (`__vitePreload(()=>import(…),["assets/a.js",…])`, `m.f=[…]` in __vite__mapDeps):
# a literal array of path strings, relative to the app's base rather than to the importing file.
_DEPS = re.compile(r"\[\s*(?:[\"'][\w@.~/-]+[\"']\s*,\s*)*[\"'][\w@.~/-]+[\"']\s*\]")
_DEP_ITEM = re.compile(r"[\"']([\w@.~/-]+)[\"']")


def _base_join(importer, dep):
    """A Vite dep ("assets/x.js") joined to the base: the importer's path up to dep's first folder
    (/app/assets/i.js + assets/x.js -> /app/assets/x.js), else the site root.
    shortcut: guesses the base from the importer's URL, read Vite's assetsURL function if it misses."""
    p = urllib.parse.urlsplit(importer)
    i = p.path.find("/" + dep.split("/", 1)[0] + "/")
    return urllib.parse.urljoin(urllib.parse.urlunsplit((p.scheme, p.netloc, p.path[:i + 1] if i >= 0 else "/", "", "")),
                                dep)


def module_urls(url, js):
    """Script URLs an ES-module bundle (Vite, Rollup, Module Federation) loads, resolved against url.
    Bare package specifiers ("react") are skipped: the bundler resolved them at build time."""
    out = []
    for rx in _MODULE_REFS:
        for spec in rx.findall(js):
            if spec.startswith(("./", "../", "/", "http://", "https://")) or "remoteEntry" in spec:
                out.append(spec)
    for arr in _DEPS.findall(js):
        for dep in _DEP_ITEM.findall(arr):
            if "/" in dep:
                out.append(dep if dep.startswith(("./", "../", "/")) else _base_join(url, dep))
    return [u for u in _urls(url, out) if _JS.search(urllib.parse.urlsplit(u).path)]


_TAG = re.compile(r"<(?:script|link)\b[^>]*>", re.I)
_ATTR = re.compile(r"""\b(src|href|rel)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)

_SCRIPT = re.compile(r"<script\b[^>]*>", re.I)
_JS_ADDRESS = re.compile(r"[\"'`]((?:https?:)?/[^\"'`\s<>\\${]{1,500}?\.m?js(?:\?[^\"'`\s<>\\]{0,500})?)\\?[\"'`]", re.I)


def html_scripts(url, html):
    """<script src> (classic and type="module") and <link rel="modulepreload"> URLs in a page, then the script
    addresses its inline scripts name or import (BE-80), also written as \\/ or \\u002F."""
    out = []
    for tag in _TAG.findall(html):
        a = {m[0].lower(): m[1] or m[2] or m[3] for m in _ATTR.findall(tag)}
        ref = a.get("src") if tag[1:7].lower() == "script" else (a.get("href") if a.get("rel", "").lower() == "modulepreload" else None)
        out += [ref] if ref else []
    for part in _SCRIPT.split(html)[1:]:
        code = re.sub(r"\\(?:/|u002f)", "/", re.split("</script", part, maxsplit=1, flags=re.I)[0], flags=re.I)
        out += _JS_ADDRESS.findall(code) + module_urls(url, code)
    return _urls(url, out)


def source_map_ref(js, url):
    """The bundle's own source map: ("url", absolute URL) or ("data", JSON bytes) or None."""
    refs = _MAP_REF.findall(js[-4096:])
    if not refs:
        return None
    ref = refs[-1]
    if ref.startswith("data:"):
        head, _, payload = ref.partition(",")
        try:
            data = base64.b64decode(payload) if head.endswith(";base64") else urllib.parse.unquote(payload).encode()
        except (binascii.Error, ValueError):
            return None
        return ("data", data)
    ref = _urls(url, [ref])
    return ("url", ref[0]) if ref else None


def safe_rel(source, root=""):
    """A source-map `sources` entry as a relative path that stays under the tree: scheme
    (webpack://, file://) dropped, query dropped, no "..", ".", empty or drive components."""
    s = posixpath.join(root, source) if root and not re.match(r"[A-Za-z][\w+.-]*:", source) else source
    s = re.sub(r"^[A-Za-z][\w+.-]*:/*", "", s.replace("\\", "/"))
    s = posixpath.normpath("/" + re.split(r"[?#]", s, maxsplit=1)[0])   # ".." resolved against a root it can't leave
    parts = [re.sub(r"[\x00-\x1f]", "_", p)[:200] for p in s.split("/") if p not in ("", ".", "..")]
    if parts and re.match(r"^[A-Za-z]:$", parts[0]):
        parts = parts[1:]
    return "/".join(parts) or None


def rebuild(smap, dest):
    """Write each source with content under dest (sanitised paths). Returns the relative paths."""
    if isinstance(smap, (bytes, str)):
        try:
            smap = json.loads(smap)
        except ValueError:
            return []
    if not isinstance(smap, dict):
        return []
    srcs, contents = smap.get("sources") or [], smap.get("sourcesContent") or []
    root = smap.get("sourceRoot")
    root = root if isinstance(root, str) else ""
    real = os.path.realpath(dest)
    out = []
    for src, body in zip(srcs, contents):
        rel = safe_rel(src, root) if isinstance(src, str) and isinstance(body, str) else None
        if not rel:
            continue
        path = os.path.join(dest, *rel.split("/"))
        if os.path.commonpath([real, os.path.realpath(path)]) != real:
            continue    # a symlink planted in the tree: never write outside it
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(body)
        except OSError:
            continue    # a name that is already a folder (or the other way round)
        out.append(rel)
    return out


_ROUTE = re.compile(r"[\"'`](/[\w\-./:{}$@~%+*]{1,200})[\"'`]")
_STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|mp4|webm|mp3)$", re.I)


def routes(text):
    """Path, route and API literals ("/api/v1/users/:id", `/x/${id}`), static files left out."""
    out = set()
    for m in _ROUTE.finditer(text):
        r = m.group(1)
        if r.startswith("//") or not re.search(r"[A-Za-z]", r) or _STATIC.search(r):
            continue
        out.add(r if r == "/" or not r.endswith("/") else r.rstrip("/") + "/")
    return out


def _pattern(route):
    segs = []
    for s in route.strip("/").split("/"):
        if s.startswith(":") or "{" in s or "$" in s or s == "*":
            segs.append("[^/]+")
        else:
            segs.append(re.escape(s))
    return re.compile("/" + "/".join(segs) + ("(?:/.*)?" if route.endswith("/") else "/?"))


def never_visited(found, visited):
    """Routes no visited path matches. A route ending in "/" is a prefix ("/api/users/" + id)."""
    seen = {p.rstrip("/") or "/" for p in visited}
    out = []
    for r in sorted(found):
        if not r.endswith("/") and not re.search(r"[:{$*]", r):
            if (r.rstrip("/") or "/") not in seen:
                out.append(r)
            continue
        rx = _pattern(r)
        if not any(rx.fullmatch(p) for p in visited):
            out.append(r)
    return out


SINKS = (
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("innerHTML", re.compile(r"\.(?:inner|outer)HTML\s*=(?!=)|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(")),
    ("postMessage-star", re.compile(r"postMessage\s*\([^;]{0,300}?,\s*[\"'`]\*[\"'`]")),
    ("origin-check", re.compile(r"\.origin\s*\.\s*(?:indexOf|includes|startsWith|endsWith|match|search)\s*\("
                                r"|origin\s*[!=]==?\s*[\"'`]\*[\"'`]")),
    ("eval", re.compile(r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(")),
    ("location-from-input", re.compile(r"location(?:\.href)?\s*=(?!=)[^;\n]{0,200}?"
                                       r"(?:search|hash|param|query|redirect|return|next|url)", re.I)),
)
PER_FILE = 20


def sinks(text, name):
    """[{"sink","file","line","snippet"}], at most PER_FILE per sink per file."""
    out = []
    for sink, rx in SINKS:
        for k, m in enumerate(rx.finditer(text)):
            if k >= PER_FILE:
                break
            a = max(0, m.start() - 60)
            snippet = re.sub(r"\s+", " ", text[a:m.end() + 60])
            out.append({"sink": sink, "file": name, "line": text.count("\n", 0, m.start()) + 1,
                        "snippet": snippet[:200]})
    return out


_CLIENT = re.compile(r"(?:^|/)((?:@[\w.-]+/)?[\w.-]*(?:api|internal)[\w.-]*[-_.]client|generated|openapi|swagger)(?:/|$)",
                     re.I)


def clients(paths):
    """Folders of generated/internal API clients (`@corp/sign-internal-client`, `generated/`)."""
    out = set()
    for p in paths:
        m = _CLIENT.search(p)
        if m:
            out.add(p[:m.end(1)])
    return sorted(out)


_JS_TYPES = ("application/javascript", "text/javascript", "application/x-javascript")


def flow_body(url, ctype, body):
    """A body the human's browser loaded (guard flow store, BE-42), fit to write under js/: a script
    served as JavaScript, or a .map that is a source map ("version" + "mappings"; only then may it be
    application/json). Never HTML or API JSON: those carry sessions and personal data, and js/ is read
    by the copilot. Tokens and JWTs are redacted as a backstop."""
    ct = (ctype or "").split(";")[0].strip().lower()
    if urllib.parse.urlsplit(url).path.endswith(".map"):
        try:
            m = json.loads(body)
        except ValueError:
            return None
        if ct not in _JS_TYPES + ("application/json",) or not (isinstance(m, dict) and "version" in m and "mappings" in m):
            return None
    elif ct not in _JS_TYPES:
        return None
    return redact_core.redact(body.decode("utf-8", "replace")).encode("utf-8")
