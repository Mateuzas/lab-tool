"""Scope gaps (BE-39, CONTRACTS §2.2): hosts a program names outside its scope list, which only you
can add. Five sources of suggestions, never added on their own:
  - text: a host named in a scope entry's description or the rules text ("the API under
    search-bff.x.com/api/*"), found on sync (`scope_suggestions` in program.json) with the sentence;
  - redirect: an in-scope host answered 30x to a sibling host of the same registrable domain that
    isn't in scope (apex -> www), read from the guard's flow log when you list them;
  - calls: a same-organisation host your browser's in-scope pages called (XHR/fetch) and the guard
    refused as not in scope (flow log: dest, referer);
  - js: a same-organisation host named in an app config/env script `recon js` saved (file, line), or
    used as a URL in any other script it saved from an in-scope host (with an excerpt, BE-46).
  - http: a host the scope list gives only as http://…, for its https side, which the guard refuses (BE-81).
A host without a quote of its own gets the sentence that names it by a subdomain label (a vendor or
backend: "the backend is provided through Clerk" for clerk.x.com). Listed strongest evidence first:
redirect, quoted, page call, config script, other script, a link to a page elsewhere; alphabetical within
each. A host the text names under an "out of scope" heading is never suggested, whatever else points to it.

  program scope [suggestions] [--handle H] [--json]
  program scope approve HOST [--handle H]       human only: the copilot is refused
  program scope reject HOST [--handle H]

Decisions live in programs/<h>/browse.json under "scope" (the browse-host overlay, §3.5: written
only on the Mac, in the guard's snapshot within ~3 s). An approved host is in scope for the guard,
recon and maps with the form the quote names (a path limits it). Every decision is appended to
programs/<h>/history.jsonl. scope.out always wins in the guard; an approval whose basis is gone
after a re-sync is flagged `review`, never removed silently.
"""

import getpass
import json
import os
import re
import sys
import urllib.parse

from bounty import browse, findings, guard, recon
from bounty.util import BountyError, append_jsonl, human_only, iso, read_json, utcnow, write_json

# Hosts a program's text names that are never its target: the platforms (and their KB/mail), and
# placeholders/references rules cite. Kept small on purpose; matched by registrable domain.
NON_TARGETS = frozenset(("intigriti.com", "intigriti.me", "intigriti.io", "hackerone.com", "bugcrowd.com",
                         "yeswehack.com", "bugcrowd-support.freshdesk.com", "example.com", "example.org", "example.net", "owasp.org",
                         "mitre.org", "first.org", "nist.gov"))
# A path on one of these names an app or a repository: a pointer to the target, not a site you may test.
LISTINGS = {"play.google.com": "android", "apps.apple.com": "ios", "itunes.apple.com": "ios", "github.com": "source",
            "gitlab.com": "source", "bitbucket.org": "source", "npmjs.com": "source", "www.npmjs.com": "source",
            "pypi.org": "source", "hub.docker.com": "source", "wordpress.org": "source",
            "marketplace.atlassian.com": "other", "chromewebstore.google.com": "other", "chrome.google.com": "other"}
# Sites a program's text links to for reading or downloading: never a gap, unless the scope names their domain.
REFERENCES = frozenset(LISTINGS) | {
    "aws.amazon.com", "www.amazon.com", "cloud.google.com", "docs.google.com", "support.google.com", "www.microsoft.com", "learn.microsoft.com",
    "developer.apple.com", "support.apple.com", "developer.android.com", "developer.mozilla.org", "bugzilla.mozilla.org", "bugs.chromium.org",
    "issues.chromium.org", "crbug.com", "bugs.webkit.org", "snapcraft.io", "flathub.org", "store.steampowered.com", "youtube.com", "wikipedia.org",
    "medium.com", "cve.org"}
# Last labels that are file names, not hosts ("app.js", "config.json").
FILE_EXTS = frozenset(("js", "mjs", "json", "html", "htm", "php", "asp", "aspx", "jsp", "css", "png", "jpg",
                       "jpeg", "gif", "svg", "xml", "txt", "md", "pdf", "zip", "yaml", "yml", "ts", "map",
                       "env", "git", "sql", "py", "rb", "sh", "exe", "mov", "csv", "log", "ini", "conf", "xlsx", "docx",
                       "apk", "ipa", "dmg", "msi", "pkg", "deb", "rpm", "appimage", "snap", "flatpak"))
_APP_NAME = re.compile(r"\.app$|^(?:com|org|io)\.", re.I)   # Acme.app, com.acme.desktop: also somebody's host names
_HEADING = re.compile(r"\s{0,3}(?:(#{1,6})\s*\S.*|\*\*[^*]+\*\*:?\s*|[^.!?]{3,80}:\s*)$")
_BULLET = re.compile(r"\s*(?:[-*+•]|\d+[.)])\s")
_OUT = re.compile(r"\bout[ -]of[ -]scope\b|\bnot in scope\b|\boff[ -]limits\b|\bexclu(?:ded|sions?)\b", re.I)
# A host (optionally :port and a path) not preceded by '@' (email) or part of a longer word.
_MENTION = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?![\w@\[-])"
                      r"(:\d{1,5})?(/[^\s)\]\"'`<>,;]*)?", re.I)
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
_WORD = re.compile(r"\b[a-z]{4,}\b", re.I)   # vendor/backend names: plain words of 4+ letters, no NLP
REDIRECTS = (301, 302, 303, 307, 308)


def _gp():
    return recon._policy_module()


def _compiled(profile, gp):
    sc = profile.get("scope") or {}
    ins, outs = [], []
    for lst, src, out in ((ins, gp.in_entries(profile), False), (outs, sc.get("out") or [], True)):
        for e in src:
            try:
                x = gp.compile_entry(e, out)
            except gp.PolicyError:
                continue
            if x is not None:
                lst.append(x)
    return ins, outs


def _enforced(e, gp):
    try:
        return gp.compile_entry(e, False) is not None
    except gp.PolicyError:
        return False


def _standing(host, ins, outs, gp):
    """'in' | 'out' | None for a host, with the guard's matchers at host level."""
    if any(gp.entry_whole_host(e) and gp.entry_matches_host(e, host, True) for e in outs):
        return "out"
    if any(gp.entry_matches_host(e, host, False) for e in ins):
        return "in"
    return None


def _texts(profile):
    """[(source, text)]: scope.in descriptions and the rules text (out descriptions name exclusions)."""
    sc, rules = profile.get("scope") or {}, profile.get("rules") or {}
    out = [("scope: " + (e.get("value") or ""), e.get("description") or "") for e in sc.get("in") or []]
    return [t for t in out + [("rules", rules.get("text") or "")] if t[1].strip()]


def under(text, title):
    """(line, heading) for each line: the heading that matches title and that the line sits under, else None. A
    heading is a # line, a bold line or one ending in a colon; a # heading keeps its smaller ones."""
    head, level, blank = None, 0, False
    for line in text.splitlines():
        m = _HEADING.match(line)
        n = len(m[1] or "#######") if m else 0
        if m and title.search(line) and not (head and n > level):
            head, level = line.strip(" #*:"), n
        elif head and (n and n <= level or level == 7 and blank and line.strip() and not _BULLET.match(line)):
            head = None
        blank = not line.strip()
        yield line, head


def named_out(profile):
    """{(host, path)} the program's text names under an "out of scope" heading; path is "" for a whole host."""
    gp = _gp()
    return {(gp.norm_host(m.group(1)), (m.group(3) or "").rstrip(".:!?*/")) for _, text in _texts(profile)
            for line, head in under(text, _OUT) if head for m in _MENTION.finditer(line)}


def _app_names(profile, gp):
    """Package and app names in the scope list, which look like hosts: com.example.app, Acme.app."""
    ins = [(e.get("type"), e["value"]) for e in gp.in_entries(profile)]
    return ({v.lower() for t, v in ins if t in ("android", "ios")}
            | {m.group(1).lower() for t, v in ins if t == "other" for m in _MENTION.finditer(v)
               if _APP_NAME.search(m.group(1)) and v[max(0, m.start() - 3):m.start()] != "://"})


def from_text(profile):
    """Hosts named in the program's own text that its scope doesn't cover: [{host, entry, quote,
    source}], one per host: the first mention without a path, else the first (shortcut: a host only
    named with two paths keeps the first, widen by hand in the profile if a program ever needs both)."""
    gp = _gp()
    ins, outs = _compiled(profile, gp)
    patterns = {"scope: " + e["value"] for e in gp.in_entries(profile) if "*" in (e.get("value") or "") and _enforced(e, gp)}
    apps, out, org, found = _app_names(profile, gp), {h for h, path in named_out(profile) if not path}, _org(profile, gp), {}
    for source, text in _texts(profile):
        for sentence in (x for line, head in under(text, _OUT) if not head for x in _SENTENCE.split(line)):
            for m in _MENTION.finditer(sentence):
                host = gp.norm_host(m.group(1))
                path = (m.group(3) or "").rstrip(".:!?")
                limited = path.strip("/*") != "" or m.group(2)
                if host in found and (limited or found[host]["entry"]["type"] == "domain"):
                    continue
                link = sentence[max(0, m.start() - 3):m.start()] == "://"
                if host in apps and not link or host in out or host.rsplit(".", 1)[-1] in FILE_EXTS or not gp.HOSTNAME_RE.match(host):
                    continue
                names, ours = {host, gp.registrable_domain(host)}, gp.registrable_domain(host) in org
                if names & NON_TARGETS or not ours and names & REFERENCES or _standing(host, ins, outs, gp):
                    continue
                value = host + (m.group(2) or "") + (path if path.strip("/*") else "")
                found[host] = {"host": host, "entry": {"type": "url" if limited else "domain", "value": value},
                               "quote": sentence.strip()[:300], "source": source}
                if link and path.strip("/*") and not ours:
                    found[host]["link"] = True   # a page elsewhere, mostly something to read: listed last
                if source in patterns:   # not covered (checked above), so the note may only link it (BE-61)
                    found[host]["off_pattern"] = True
    return list(found.values())


def vendor_words(profile):
    """{word: (sentence, source)}: every 4+ letter word of the program's text outside host names,
    lower-cased, with the first sentence that has it (BE-41)."""
    out = {}
    for source, text in _texts(profile):
        for sentence in _SENTENCE.split(text):
            for w in _WORD.findall(_MENTION.sub(" ", sentence)):   # not the pieces of a named host
                out.setdefault(w.lower(), (sentence.strip()[:300], source))
    return out


def vendor_quote(host, words, gp):
    """(word, sentence, source) when a label left of the registrable domain is a word of the text
    (clerk.engelvoelkers.com + "...provided through Clerk"), else None."""
    for label in host[:-len(gp.registrable_domain(host))].split("."):
        if label in words:
            return (label,) + words[label]
    return None


def rank(s):
    """Sort key, strongest evidence first: redirect, quoted (text or vendor), page call, config script,
    other script, a link to a page on another domain; then host."""
    e = s.get("evidence") or {}
    return (5 if s.get("link") else 0 if "location" in e else 1 if s.get("quote") else 2 if "url" in e else 4 if "excerpt" in e else 3, s["host"])


def from_http(profile):
    """The https side of a host the scope list gives only as http://host[/path] (BE-81): refused as written, though the
    program most likely means the site. Not for a wildcard or an entry with a port; the first path per host."""
    gp, found = _gp(), {}
    ins, outs = _compiled(profile, gp)
    for e in ins:
        host, path = e.host, e.path or "/"
        if e.scheme == "http" and not e.port and "*" not in host and host not in found and not any(
                gp.entry_matches(x, host, "https", 443, path, out) for xs, out in ((ins, False), (outs, True)) for x in xs):
            found[host] = {"host": host, "entry": {"type": "domain", "value": host} if path == "/" else {"type": "url", "value": host + path},
                           "quote": e.source, "source": "scope list: only http, so https is refused", "http_only": True}
    return list(found.values())


def from_redirects(profile, records):
    """An in-scope host's 30x to a sibling host (same registrable domain) that isn't in scope:
    [{host, entry, evidence: {from, status, location, ts}}], the latest per host."""
    gp = _gp()
    ins, outs = _compiled(profile, gp)
    found = {}
    for r in records:
        if r.get("decision") != "allowed" or r.get("category") != "target" or r.get("status") not in REDIRECTS:
            continue
        loc, src = r.get("location") or "", r.get("url") or ""
        try:
            to = gp.norm_host(urllib.parse.urlsplit(urllib.parse.urljoin(src, loc)).hostname)
        except ValueError:
            continue
        frm = gp.norm_host(r.get("host"))
        if not to or to == frm or gp.is_ip_literal(to) or not gp.HOSTNAME_RE.match(to):
            continue
        if gp.registrable_domain(to) != gp.registrable_domain(frm) or _standing(to, ins, outs, gp):
            continue
        found[to] = {"host": to, "entry": {"type": "domain", "value": to},
                     "evidence": {"from": src, "status": r.get("status"), "location": loc, "ts": r.get("ts")}}
    return list(found.values())


def _org(profile, gp):
    """Registrable domains of every host the scope names (BE-31's "same organisation")."""
    out = set()
    sc = profile.get("scope") or {}
    for e in list(sc.get("in") or []) + list(sc.get("out") or []):
        try:
            x = gp.compile_entry(e, True)
        except gp.PolicyError:
            continue
        base = x.host[2:] if x is not None and x.host.startswith("*.") else (x.host if x is not None else "")
        if base and "*" not in base and not gp.is_ip_literal(base):
            out.add(gp.registrable_domain(base))
    return out


def _sibling(host, ins, outs, gp, org):
    """A same-organisation host name that is neither in nor out of scope."""
    return (bool(host) and gp.HOSTNAME_RE.match(host) is not None and not gp.is_ip_literal(host)
            and gp.registrable_domain(host) in org and not _standing(host, ins, outs, gp))


def from_calls(profile, records):
    """Hosts your browser's in-scope pages called (XHR/fetch: Sec-Fetch-Dest empty, or a Referer from
    an in-scope page), or any host the program's text names by a label (vendor_quote), that the guard
    refused as not in scope, same organisation only (third parties pass the guard anyway, §3.7):
    [{host, entry, evidence: {ts, referer, url}}], the latest per host."""
    gp = _gp()
    ins, outs = _compiled(profile, gp)
    org, found, words = _org(profile, gp), {}, vendor_words(profile)
    for r in records:
        if r.get("decision") != "refused" or r.get("reason") != "not-in-scope" or r.get("actor") != "human":
            continue
        ref = r.get("referer") or ""
        try:
            ref_host = gp.norm_host(urllib.parse.urlsplit(ref).hostname) if ref else ""
        except ValueError:
            ref_host = ""
        host = gp.norm_host(r.get("host"))
        if r.get("dest") != "empty" and _standing(ref_host, ins, outs, gp) != "in" \
                and not (host and vendor_quote(host, words, gp)):
            continue
        if _sibling(host, ins, outs, gp, org):
            found[host] = {"host": host, "entry": {"type": "domain", "value": host},
                           "evidence": {"ts": r.get("ts"), "referer": ref or None, "url": r.get("url")}}
    return list(found.values())


_CONFIG_FILE = re.compile(r"(^|[-_.])(env|environment|config|settings|runtime-config)([-_.]|$)", re.I)


def from_js(profile, js_dir):
    """Hosts named in the app config/env scripts `recon js` saved (work/<h>/js/<host>/…, §10.7), e.g.
    env-prod.js listing api/hasura/kyc hosts, or used as a URL in any other script of an in-scope host
    (libraries left out): same organisation, not in scope. [{host, entry, evidence: {file, line}}], the
    first mention per host; a host no config script names also has evidence.excerpt (bundles are one line)."""
    gp = _gp()
    ins, outs = _compiled(profile, gp)
    org, found, bundled = _org(profile, gp), {}, {}
    # "//host" or its JSON-escaped form; anchored on the org's domains to stay fast on 100s of MB
    url_host = re.compile(r"/\\?/((?:[a-z0-9-]+\.)*(?:%s))(?![\w-]|\.\w)" % "|".join(map(re.escape, sorted(org))), re.I)
    for root, dirs, files in os.walk(js_dir):
        dirs.sort()
        parts = os.path.relpath(root, js_dir).split(os.sep)
        app = "node_modules" not in parts and _standing(parts[0], ins, outs, gp) == "in"
        for name in sorted(files):
            config = _CONFIG_FILE.search(name.rsplit(".", 1)[0])
            if not name.endswith((".js", ".mjs", ".json") if config else (".js", ".mjs")) or not (config or app):
                continue
            p = os.path.join(root, name)
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    text = f.read(2 << 20 if config else 20 << 20)   # 20 MB: bounty-js's per-file cap
            except OSError:
                continue
            if not config:
                for m in url_host.finditer(text):
                    host = gp.norm_host(m.group(1))
                    if host not in bundled and _sibling(host, ins, outs, gp, org):
                        near = " ".join(text[max(0, m.start() - 40):m.end() + 60].split())
                        bundled[host] = {"host": host, "entry": {"type": "domain", "value": host},
                                         "evidence": {"file": os.path.relpath(p, js_dir),
                                                      "line": text.count("\n", 0, m.start()) + 1,
                                                      "excerpt": "".join(c for c in near if c.isprintable())}}
                continue
            for no, line in enumerate(text.splitlines(), 1):
                for m in _MENTION.finditer(line):
                    host = gp.norm_host(m.group(1))
                    if host not in found and host.rsplit(".", 1)[-1] not in FILE_EXTS \
                            and _sibling(host, ins, outs, gp, org):
                        found[host] = {"host": host, "entry": {"type": "domain", "value": host},
                                       "evidence": {"file": os.path.relpath(p, js_dir), "line": no}}
    return list(found.values()) + [s for h, s in bundled.items() if h not in found]


def _found(ws, handle, profile, records):
    """Every machine-found suggestion, text first (its quote is the best basis); one without a quote
    gets the sentence that names its vendor label, if any."""
    recs = _flow_records(handle) if records is None else records
    found = (from_text(profile) + from_http(profile) + from_redirects(profile, recs)   # fresh, not the sync copy
             + from_calls(profile, recs) + from_js(profile, os.path.join(ws, "work", handle, "js")))
    gp, words, out = _gp(), vendor_words(profile), {h for h, path in named_out(profile) if not path}
    found = [s for s in found if s["host"] not in out]
    for s in found:
        v = None if s.get("quote") else vendor_quote(s["host"], words, gp)
        if v:
            s.update(vendor=v[0], quote=v[1], source=v[2])
    return found


def _flow_records(handle):
    try:
        return guard.flow_records(handle)[1]
    except BountyError:
        return []   # guard not running: text suggestions only


def _load(ws, h):
    d = read_json(browse.path(ws, h), {}) or {}
    return d if isinstance(d, dict) else {}


def _versions(profile):
    return [(profile.get("scope") or {}).get("version"), (profile.get("rules") or {}).get("version")]


def review_reason(profile, approval, ins=None, outs=None):
    """Why an approval needs a look after the program changed, or None: the host is out of scope now
    (the guard refuses it anyway), or the sentence it was approved on is gone from a newer scope/rules."""
    gp = _gp()
    if ins is None:
        ins, outs = _compiled(profile, gp)
    host = gp.norm_host(approval.get("host"))
    if _standing(host, [], outs, gp) == "out":
        return "now out of scope"
    q = approval.get("quote")
    said = [t for _, t in _texts(profile)] + [e.get("value") or "" for e in (profile.get("scope") or {}).get("in") or []]
    if q and approval.get("basis") != _versions(profile) and not any(q in t for t in said):
        return "the program's text no longer says this"
    return None


def _profile(ws, handle):
    """Not load_profile: a program whose scope.in is all prose has nothing the guard can enforce until
    you approve its first host (BE-49). The guard still refuses to run it before that."""
    profile = recon.read_profile(ws, handle)
    if not isinstance(profile.get("scope"), dict):
        raise BountyError("profile", "%s has no scope (detail: %s); run programs sync after joining"
                          % (handle, profile.get("detail")), 4)
    return profile


def _exceptions(profile):
    """Your exceptions with `review`: why one doesn't apply any more, or None."""
    gp, rows = _gp(), []
    for url, rec in gp.exceptions(profile):
        try:
            gp.compile_exception(url, rec, (profile.get("scope") or {}).get("out") or [])
            why = None
        except gp.PolicyError as e:
            why = e.message
        rows.append(dict(rec, path=url, review=why))
    return rows


def suggestions(ws, handle, records=None):
    """{"handle", "suggestions": [...], "approved": [... with "review"], "rejected": [...], "exceptions": [...]}."""
    profile = _profile(ws, handle)
    decided = _load(ws, handle).get("scope") or {}
    sugg = {}
    for s in _found(ws, handle, profile, records):
        cur = sugg.setdefault(s["host"], dict(s, quote=s.get("quote"), source=s.get("source")))
        if cur.get("evidence") is None:
            cur["evidence"] = s.get("evidence")
    gp = _gp()
    ins, outs = _compiled(profile, gp)
    approved, rejected = [], []
    for host, a in sorted(decided.items()):
        if not isinstance(a, dict):
            continue
        row = dict(a, host=host)
        if a.get("status") == "approved":
            row["review"] = review_reason(profile, row, ins, outs)
            approved.append(row)
        elif a.get("status") == "rejected":
            rejected.append(row)
    # a suggestion is shown until decided, and only while it is still outside the scope
    shown = sorted((dict(s, evidence=s.get("evidence")) for h, s in sugg.items()
                    if h not in decided and (s.get("http_only") or not _standing(h, ins, outs, gp))), key=rank)
    return {"handle": handle, "suggestions": shown, "approved": approved, "rejected": rejected,
            "exceptions": _exceptions(profile)}


def list_cmd(ws, handle=None, as_json=False, out=sys.stdout, records=None):
    d = suggestions(ws, findings.default_handle(handle), records)
    if as_json:
        out.write(json.dumps(d) + "\n")
        return 0
    w = out.write
    w("scope suggestions for %s:%s\n" % (d["handle"], "" if d["suggestions"] else " none"))
    for s in d["suggestions"]:
        w("  %-40s %s\n" % (s["host"], s["entry"]["value"]))
        if s.get("quote"):
            w("      \"%s\" (%s%s)\n" % (s["quote"], s["source"], "; names " + s["vendor"] if s.get("vendor")
                                              else "; doesn't match that pattern" if s.get("off_pattern") else ""))
        w("      %s\n" % evidence_text(s["evidence"]) if s.get("evidence") else "")
    if d["suggestions"]:
        w("approve (you only): program scope approve HOST · dismiss: program scope reject HOST\n")
    for a in d["approved"]:
        w("approved %-31s %s by %s at %s%s\n" % (a["host"], a["entry"]["value"], a.get("by"), a.get("at"),
                                               "  REVIEW: " + a["review"] if a.get("review") else ""))
    for a in d["rejected"]:
        w("rejected %-31s by %s at %s\n" % (a["host"], a.get("by"), a.get("at")))
    for x in d["exceptions"]:
        w(exception_text(x))
    return 0


def exception_text(x):
    return "exception %s is open inside %s, by %s at %s%s\n" % (
        x["path"], x.get("of"), x.get("by"), x.get("at"), "  NOT APPLIED: " + x["review"] if x["review"] else "")


def evidence_text(e):
    """One line for an evidence object of any source."""
    if "location" in e:
        return "%s answered %s -> %s" % (e.get("from"), e.get("status"), e.get("location"))
    if "file" in e:
        return "named in %s line %s (recon js)%s" % (e.get("file"), e.get("line"),
                                                     ": …%s…" % e["excerpt"] if e.get("excerpt") else "")
    return "called at %s from %s: %s" % (e.get("ts"), e.get("referer") or "(no referer, XHR/fetch)", e.get("url"))


def _human_only():
    human_only("only you can widen a program's scope: run this yourself, not from the copilot")


def decide(ws, host, approve, handle=None, out=sys.stdout, records=None):
    """approve / reject HOST: stored in browse.json "scope" with its basis, logged to history.jsonl."""
    _human_only()
    h = findings.default_handle(handle)
    gp = _gp()
    host_n = gp.norm_host(host or "")
    if not gp.HOSTNAME_RE.match(host_n) or gp.is_ip_literal(host_n):
        raise BountyError("usage", "%r is not a host name" % host, 64)
    profile = _profile(ws, h)
    over = _load(ws, h)
    decided = over.get("scope") if isinstance(over.get("scope"), dict) else {}
    prev = decided.get(host_n) if isinstance(decided.get(host_n), dict) else None
    ins, outs = _compiled(profile, gp)
    if approve and _standing(host_n, [], outs, gp) == "out":
        raise BountyError("usage", "%s is out of scope for %s: it can't be approved" % (host_n, h), 64)
    found = None
    for s in _found(ws, h, profile, records):
        found = found or (s if s["host"] == host_n else None)
    if found is None and prev is None:
        raise BountyError("usage", "%s is not a scope suggestion for %s (program scope suggestions)" % (host_n, h), 64)
    if approve and found is None and prev.get("status") != "approved":
        raise BountyError("usage", "%s is no longer suggested by the program's text or flows" % host_n, 64)
    base = found or prev
    rec = {"status": "approved" if approve else "rejected", "entry": base["entry"], "quote": base.get("quote"),
           "source": base.get("source"), "evidence": base.get("evidence"), "by": getpass.getuser(),
           "at": iso(utcnow()), "basis": _versions(profile)}
    decided[host_n] = rec
    over["scope"] = decided
    write_json(browse.path(ws, h), over)
    append_jsonl(os.path.join(ws, "programs", h, "history.jsonl"),
                 [{"ts": rec["at"], "kind": "scope-approved" if approve else "scope-rejected",
                   "detail": dict(rec, host=host_n)}])
    if approve:
        try:
            recon.load_profile(ws, h)
            then = "the guard picks it up within a few seconds"
        except BountyError as e:   # another entry the guard can't read
            then = "but the guard still refuses the program: " + e.message
        out.write("%s is now in scope for %s as %s (you approved it); %s\n" % (host_n, h, rec["entry"]["value"], then))
    else:
        out.write("%s rejected for %s%s\n" % (host_n, h, ": no longer in scope" if prev and prev.get("status") == "approved" else ""))
    return 0


def exception(ws, url, add, handle=None, out=sys.stdout):
    """except / unexcept URL (CONTRACTS §2.3, BE-53): open one path inside a scope.out path exclusion whose
    own note allows it (your account's part of an API), or close it again. Every method, that path only."""
    _human_only()
    h, gp = findings.default_handle(handle), _gp()
    profile, over = _profile(ws, h), _load(ws, h)
    try:
        p = urllib.parse.urlsplit(url if "://" in url else "//" + url)
        key = gp.norm_host(p.netloc) + p.path.rstrip("/")
    except ValueError:
        raise BountyError("usage", "%r is not a URL" % url, 64)
    exc = over.get("exceptions") if isinstance(over.get("exceptions"), dict) else {}
    if add:
        outs = (profile.get("scope") or {}).get("out") or []
        hits = []
        for e in outs:
            try:
                x = gp.compile_entry(e, True)
            except gp.PolicyError:
                continue
            if x is not None and gp.entry_matches(x, gp.norm_host(p.hostname), None, None, p.path, True):
                hits.append(e)
        if len(hits) != 1:
            raise BountyError("usage", "%s is inside %d exclusions of %s; an exception needs exactly one" % (key, len(hits), h), 64)
        rec = {"of": hits[0]["value"], "note": hits[0].get("description") or "", "by": getpass.getuser(), "at": iso(utcnow())}
        try:
            if p.query or p.fragment:
                raise gp.PolicyError("give a path without a query")
            gp.compile_exception(key, rec, outs)
        except gp.PolicyError as e:
            raise BountyError("usage", "no exception for %s: %s" % (key, e.message), 64)
        exc[key] = rec
    else:
        rec = exc.pop(key, None)
        if rec is None:
            raise BountyError("usage", "%s has no exception for %s" % (h, key), 64)
    write_json(browse.path(ws, h), dict(over, exceptions=exc))
    append_jsonl(os.path.join(ws, "programs", h, "history.jsonl"),
                 [{"ts": iso(utcnow()), "kind": "scope-exception-added" if add else "scope-exception-removed",
                   "detail": dict(rec, path=key)}])
    if add:
        out.write("%s is open for %s: every method, for you, tools and Claude; the rest of %s stays refused\n"
                  "the program's note: \"%s\"\nonly for your own test accounts: the guard can't check whose path this is\n"
                  % (key, h, rec["of"], rec["note"]))
    else:
        out.write("%s is closed again for %s\n" % (key, h))
    return 0
