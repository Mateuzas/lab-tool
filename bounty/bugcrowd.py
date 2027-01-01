"""`program load LINK` (CONTRACTS §2.5, ADR 014): one Bugcrowd program through Bugcrowd's Hacker API, when you ask.

The profile has the shape of a synced one, so the guard, recon, findings and Claude treat it the same. Nothing
loads it again by itself: sync, rank, changes and the notifier only know Intigriti. The API returns the whole
program page, which is kept as the rules text; `program page` shows it.
"""

import json
import os
import re
import sys
import urllib.parse

from bounty import guard, intigriti, manual, normalise, scope as gaps
from bounty.config import load_ranking
from bounty.util import LOADED, BountyError, human_only, iso, read_json, utcnow, write_json

TOKEN_ENV, USERNAME_ENV = "BUGCROWD_TOKEN", "BUGCROWD_USERNAME"
_LINK = re.compile(r"^(?:https://)?(?:www\.)?bugcrowd\.com/(?:engagements/)?([A-Za-z0-9][A-Za-z0-9_-]{0,99})/?(?:[?#].*)?$")
_WHO = r"[<{\[][^<>{}\[\]\n]*(?:user ?name|handle)[^<>{}\[\]\n]*[>}\]]"   # <BugcrowdUsername>, {username}, [your H1 handle]
_HEADER = re.compile(r"\b(X-[\w-]+) ?: ?([^\s\"'`:]*%s[^\s\"'`]*)" % _WHO, re.I)
_AGENT = re.compile(r"[^\s\"'`]*%s[^\s\"'`]*" % _WHO, re.I)
_WORDS = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten")
_RATE = re.compile(r"\b(?:(less than|fewer than|under|below) )?(\d[\d,]*(?:\.\d+)?|" + "|".join(_WORDS[1:]) + r") ?(?:https? )?(?:(?:requests?|reqs?) ?(?:/|per|an?|each|every) ?(second|sec|s|minute|min|m|hour|h)|(rps|qps))\b", re.I)
_PER = {"s": 1.0, "m": 60.0, "h": 3600.0, "r": 1.0, "q": 1.0}
_TOOLS = re.compile(r"\bautomat\w*[ /-](?:\w+[ /-]){0,3}(?:scan|tool|test)|\bscanners?\b", re.I)
_SCRIPTS = re.compile(r"\bscripts?\b|\bfuzz\w*|\btooling\b", re.I)
_SHORTENERS = frozenset(("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rebrand.ly", "lnkd.in"))
_BANNED = re.compile(r"\bno (?:automat|scan)|prohibited|forbidden|not (?:be )?(?:allowed|permitted)|(?:do not|don't|never) (?:use|run|perform)|refrain"
                     r"|unless (?:\w+ )?(?:allowed|permitted|approved)|without (?:\w+ ){0,3}(?:permission|approval|consent)", re.I)
_BAN_TITLE = re.compile(r"disqualif|prohibit|forbidden|banned|not (?:be )?(?:allowed|permitted)|\b(?:do not|don['’]?ts?|never)\b", re.I)
_REPORTED = re.compile(r"\b(?:reports?|submissions?|findings|results|output)\b", re.I)
_ACCOUNTS = re.compile(r"\baccounts?\b|\bsign(?:ed|ing)?[ -]?up\b|\bregister", re.I)
_PLATFORM = re.compile(r"bugcrowd|hacker ?one", re.I)   # also in their alias domains, bugcrowdninja.com and wearehackerone.com
_AI = re.compile(r"\b(?:AI|LLMs?|ChatGPT|Claude)\b|artificial intelligence|language models?", re.I)
_RULE = re.compile(r"\b(?:must|may not|should not|allowed|permitted|disclose[ds]?|avoid|restricted|automated|generated)\b", re.I)
_LIMITS = re.compile(r"\b(?:except|exclu\w+|only|not?|without|other than)\b", re.I)
_REPORTS = re.compile(r"\b(?:reports?|submissions?|findings|results|output|vulnerabilities)\b[^.]*\b(?:from|by)\b", re.I)


class Client(intigriti.Client):
    platform, host, scheme = "Bugcrowd", "hacker-api.bugcrowd.com", "Token "
    base = "https://hacker-api.bugcrowd.com/v1"

    def __init__(self, token, **kw):
        super().__init__(re.sub(r"^Token\s+", "", token or ""), **kw)

    def read(self, path, params=None, missing=None):
        r = self.get(path, params)
        if r.status == 404 and missing is not None:
            return missing
        if r.status != 200:
            raise BountyError("api", "%s answered HTTP %d on GET %s" % (self.platform, r.status, path), 3)
        return r.json()

    def find(self, slug):
        """The engagement a link names. The list has no filter, so page through it (100 a page, ~500 in all)."""
        offset = 0
        while True:
            page = self.read("/engagements", {"limit": 100, "offset": offset})
            rows = page.get("data") or []
            for row in rows:
                if (row["attributes"].get("code") or "").lower() == slug.lower():
                    return row
            offset += len(rows)
            if not rows or not (page.get("pagination") or {}).get("has_more"):
                raise BountyError("usage", "Bugcrowd's list has no program %s that you can see" % slug, 64)


def entry(target, out=False):
    """A target as a scope entry. Only what the guard itself can read as a host, URL, wildcard or range is
    enforceable; the rest (an app, a sentence) keeps its text as type android, ios, source or other. An app in scope
    (or source code, or what HackerOne calls neither web nor network: "closed")
    opens nothing: its package name (com.example.app) is somebody's host name, its link often a stranger's download page."""
    gp = guard._policy_module()
    value = " ".join((target.get("value") or "").split())
    e = {"value": value, "description": target.get("reason") or target.get("description") or ""}
    kind = target.get("type") if target.get("type") in ("android", "ios", "source") else "other"
    label = re.search(r"\s*\(([^()]*)\)$", value)   # 'https://x.com (Website)' is x.com, '(except /blog)' isn't
    host_text = value[:label.start()] if label and (out or not _LIMITS.search(label[1])) else value
    if host_text and " " not in host_text and (out or kind == "other" and target.get("type") != "closed"):
        c = manual.classify(host_text)
        try:
            x = gp.compile_entry(c, out)
        except gp.PolicyError:
            x = None
        if x is not None and x.kind == "url" and x.path.strip("/*") and x.host in gaps.LISTINGS:
            x, kind = None, gaps.LISTINGS[x.host]
        if x is not None:
            return dict(e, type=c["type"], value=c["value"])
    return dict(e, type=kind)


def _plain(line):
    """Without markdown marks (the _ inside a name stays) and the list bullet."""
    return re.sub(r"[*`]|\\(?=[_<>*\[\]])|(?<!\w)_|_(?!\w)", "", line).strip().lstrip("+-• ")


def rules_from(text):
    """(rule fields, notes): what the page's sentences say about headers, rate, tools and test accounts. A note quotes
    the line a rule came from, or one that seems to name a rule this can't read. A heading like "Prohibited" counts for
    the lines under it."""
    found, notes, rates = {"request_header": None, "user_agent": None, "automation": "unknown"}, [], []
    for line, title in ((_plain(line), title) for line, title in gaps.under(text, _BAN_TITLE)):
        about_agent = re.search(r"user[- ]?agent", line, re.I)
        header, named = _HEADER.search(line), _AGENT.search(line)
        if header and not found["request_header"]:
            found["request_header"] = _template(header[1] + ": " + header[2], True)
            notes.append("header rule: " + line)
        elif about_agent and named and not found["user_agent"]:
            found["user_agent"] = _template(named[0], False) + " {useragent}"
            notes.append("User-Agent rule: " + line)
        elif re.search(r"\bheader\b|user[- ]?agent", line, re.I) and re.search(r"\b(?:add|include|set|append|must|identify)\b", line, re.I) \
                and re.search(r"bugcrowd|hacker ?one|\bh1\b|user ?name|handle", line, re.I):
            notes.append("CHECK, maybe a header rule: " + line)
        elif _ACCOUNTS.search(line) and _PLATFORM.search(line) and re.search(r"\b(?:must|should|use|using|include|contain|need|only)\b", line, re.I):
            notes.append("CHECK, maybe a rule about test accounts: " + line)
        for below, n, per, rps in _RATE.findall(line):
            word = n.lower() in _WORDS
            count = float(_WORDS.index(n.lower()) if word else n.replace(",", ""))
            rate = (count - bool(below) if count > 1 else count / (1 + bool(below))) / _PER[(per or rps)[0].lower()]
            rates.append(min(rate, guard._policy_module().DEFAULT_RPS) if word else rate)   # words only slow it down
            notes.append(("CHECK, a rate in words, the guard sends at most %g a second: " % round(rates[-1], 3) if word else "rate rule: ") + line)
        for x in re.split(r"(?<=[.!?])\s+", line):
            if _TOOLS.search(x) and not _REPORTS.search(x):
                listed = title and not _BANNED.search(x) and not _REPORTED.search(x)   # "scanner output" there is about reports
                banned = _BANNED.search(x) or listed
                found["automation"] = "forbidden" if banned else found["automation"]
                notes.append(("no automated tools%s: " % (', listed under "%s"' % title if listed else "") if banned
                              else "CHECK, maybe a rule about tools: ") + x)
            elif _SCRIPTS.search(x) and not _REPORTS.search(x) and (title or _BANNED.search(x) or _RULE.search(x)):
                notes.append("CHECK, maybe a rule about tools: " + x)
            elif _AI.search(x) and (title or _BANNED.search(x) or _RULE.search(x)):
                notes.append("CHECK, maybe a rule about AI: " + x)
    rates = [r for r in rates if r > 0]
    found["rate_limit_rps"] = normalise._num(round(min(rates), 3)) or None if rates else None
    return found, [n[:300] for n in dict.fromkeys(notes)]


def _template(text, header):
    text = re.sub(_WHO, "{username}", text, flags=re.I).strip(".,;")
    return normalise.identification(text, header) if header else text


def _short(url, name):
    """Whether a target is a short link: a known service, or the program's name with a dot in it (acm.es/x of Acmes)."""
    host = (urllib.parse.urlsplit(url if "://" in url else "//" + url).hostname or "").lower()
    path = url.split(host, 1)[-1].strip("/*") if host else ""
    return bool(path) and (host in _SHORTENERS or host not in name.lower()
                           and re.sub(r"[^a-z0-9]", "", host) in re.sub(r"[^a-z0-9]", "", name.lower()))


def scope_notes(ins, outs, name):
    """What the guard makes of the scope that you wouldn't expect, one note per kind (a program can have thousands)."""
    def note(why, values):
        return ["CHECK, %s: %s%s" % (why, "; ".join(values[:20]), " and %d more" % (len(values) - 20) if values[20:] else "")] if values else []
    blocks = guard._policy_module().compile_entry
    return (note("out of scope but not a host the guard can block", [e["value"] for e in outs if e["type"] == "other" and blocks(e, True) is None])
            + note("in scope but not opened, because the guard can't read it as an address or it isn't listed as one",
                   [e["value"] for e in ins if e["type"] == "other" and re.fullmatch(r"\S+\.\S+", e["value"])])
            + note("a short link: the guard opens the link, not the site it leads to",
                   [e["value"] for e in ins if e["type"] == "url" and _short(e["value"], name)]))


def _money(r):
    def usd(c):
        return "$%s" % normalise._num(c / 100.0)
    return ", ".join("%s %s–%s" % (p.upper(), usd(v["min_cents"]), usd(v["max_cents"])) for p, v in sorted((r or {}).items())
                     if isinstance(v, dict) and v.get("min_cents") is not None and v.get("max_cents") is not None)


def _file(resource):
    return urllib.parse.unquote(resource.get("name") or "unnamed")


def page_text(brief, scope, news):
    parts = [brief.get("tagline"), brief.get("description")]
    for title, k in (("Targets", "targets_overview"), ("More rules", "additional_information")):
        parts += ["# %s\n%s" % (title, brief[k])] if brief.get(k) else []
    groups = {}
    for t in scope.get("in_scope") or []:
        g = groups.setdefault(t.get("target_group_name") or "In scope", [_money(t.get("reward_range")), t.get("target_group_description") or "", []])
        g[2].append(t.get("value") or "")
    parts += ["# Target group: %s\n%s\n%s\n%s" % (name, "Rewards: " + money if money else "No reward amounts", ", ".join(names), text)
              for name, (money, text, names) in groups.items()]
    if scope.get("vrt_exclusions"):
        parts.append("# Excluded vulnerability types\n" + json.dumps(scope["vrt_exclusions"], ensure_ascii=False))
    if brief.get("resources"):
        parts.append("# Attached files (on Bugcrowd only, not read here)\n" + "\n".join(map(_file, brief["resources"])))
    terms = brief.get("disclosure") or {}
    parts.append("# Disclosure\n" + ("Coordinated disclosure is possible: ask first." if terms.get("coordinated_disclosure") else "Don't disclose."))
    parts += ["# Announcement %s: %s\n%s" % ((a.get("published_at") or "")[:10], a.get("title"), a.get("body") or "")
              for a in (x["attributes"] for x in news)]
    return "\n\n".join(p.strip() for p in parts if p and p.strip())


def profile(row, scope, brief, news, prev, fx, now):
    """(program.json, notes)"""
    a, prev = row["attributes"], prev or {}
    text = page_text(brief, scope, news)
    # rules hide in the targets' own notes too. An announcement's numbers are news, not rules: read, not parsed
    own = dict.fromkeys(t.get(k) or "" for l, k in (("in_scope", "description"), ("out_of_scope", "reason")) for t in scope.get(l) or [])
    found, notes = rules_from("\n".join([page_text(brief, scope, [])] + list(own)))
    cents = [v["max_cents"] for t in scope.get("in_scope") or [] for v in (t.get("reward_range") or {}).values()
             if isinstance(v, dict) and v.get("max_cents")]
    lows = [v["min_cents"] for t in scope.get("in_scope") or [] for v in (t.get("reward_range") or {}).values()
            if isinstance(v, dict) and v.get("min_cents")]
    ins, outs = [entry(t) for t in scope.get("in_scope") or []], [entry(t, True) for t in scope.get("out_of_scope") or []]
    notes += scope_notes(ins, outs, a.get("name") or "")
    notes += ["CHECK, an attached file that may hold scope or rules, open it on Bugcrowd: " + _file(f)
              for f in brief.get("resources") or [] if not (f.get("file_type") or "").startswith("image/")]
    lo, hi = normalise._num(min(lows) / 100.0) if lows else None, normalise._num(max(cents) / 100.0) if cents else None
    harbour = a.get("safe_harbor_status")
    return {
        "schema": 1, "handle": "bugcrowd-" + normalise.slug(a["code"]), "platform": "bugcrowd", "platform_id": row["id"],
        "name": a.get("name"), "url": "https://bugcrowd.com/engagements/" + a["code"], "status": "open",
        "confidentiality": None, "industry": a.get("industry"), "detail": "ok", "synced_at": now,
        "first_seen_at": prev.get("first_seen_at") or now,
        "bounty": {"min": lo, "max": hi, "currency": "USD" if hi else None,
                   "min_eur": normalise.to_eur(lo, "USD", fx), "max_eur": normalise.to_eur(hi, "USD", fx)},
        "scope": {"version": scope.get("last_updated_at"), "changed_at": scope.get("last_updated_at"), "in": ins, "out": outs},
        "rules": dict(found, version=brief.get("version_id"), changed_at=brief.get("published_at"), intigriti_me=False,
                      safe_harbour={"full": True, "partial": True, "declined": False}.get(harbour),
                      ai_use=(prev.get("rules") or {}).get("ai_use") or "unknown", text=text),
        "legal_basis": "program",
    }, notes


def load(ws, link, as_json=False, out=sys.stdout, client=None, no_scanners=False):
    human_only("only you can load a program: use n in Lab Tool, or run this yourself")
    m = _LINK.match((link or "").strip())
    if not m:
        raise BountyError("usage", "that isn't a Bugcrowd or HackerOne program link (https://bugcrowd.com/engagements/…, https://hackerone.com/…)", 64)
    client = client or Client(os.environ.get(TOKEN_ENV))
    row = client.find(m[1])
    a, api = row["attributes"], "/engagements/%s/" % row["id"]
    path = os.path.join(ws, "programs", "bugcrowd-" + normalise.slug(a["code"]), "program.json")
    prev = read_json(path)
    if a.get("state") != "in_progress":
        raise closed(path, prev, "bugcrowd", a.get("name"), a.get("state"), a.get("paused_reason"))
    scope, brief = client.read(api + "scope", missing={}), client.read(api + "brief", missing={})
    if not scope.get("in_scope") or not brief:
        raise BountyError("usage", "Bugcrowd doesn't show you %s's scope: join the program there first" % a.get("name"), 64)
    news = client.read(api + "announcements", {"limit": 10}, missing={}).get("data") or []
    p, notes = profile(row, scope, brief, news, prev, load_ranking(ws)["fx"], iso(utcnow()))
    return store(ws, p, notes, as_json, out, no_scanners)


def closed(path, prev, platform, name, state, reason=None):
    if prev:   # `program use` refuses it from now on
        write_json(path, dict(prev, status="suspended", synced_at=iso(utcnow())))
    return BountyError("usage", "%s isn't open on %s (%s)%s. Don't test it; if the guard has it active, stop the guard" % (
        name, LOADED[platform], (state or "unknown").replace("_", " "), ": " + " ".join(reason.split())[:300].rstrip(".") if reason else ""), 64)


def store(ws, p, notes, as_json, out, no_scanners):
    path = os.path.join(ws, "programs", p["handle"], "program.json")
    if p["rules"]["automation"] == "forbidden" and not no_scanners:
        notes.insert(0, 'CHECK, this rule stops Claude too, not only scanners. If the page bans only scanning, load it again with "No scanners"')
    p["rules"].update({"automation": "forbidden"} if no_scanners else {}, claude_single=no_scanners)
    gp = guard._policy_module()
    try:
        policy = gp.Policy(p, "check", None, p["handle"])
        by = lambda h: next((" (through %s)" % e.host for e in policy.scope_in if "*" in e.host and gp.entry_matches_host(e, h, False)), "")
        still = sorted(h + path + by(h) for h, path in gaps.named_out(p) if policy.host_decision(h) == (None, "target")
                       and policy.scope_decision(h, "https", 443, path or "/")[0] is None)
        if still:
            notes.insert(0, "CHECK, the page names these under an out-of-scope heading, but the guard opens them: %s%s" % (
                ", ".join(still[:20]), " and %d more" % (len(still) - 20) if still[20:] else ""))
    except gp.PolicyError as e:   # saved all the same: its page may name the hosts to approve (`l` in the app)
        notes.insert(0, "CHECK, the guard can't use this yet: " + e.message)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    write_json(path, p)
    enforced = sum(gp.compile_entry(e, False) is not None for e in p["scope"]["in"])
    if as_json:
        out.write(json.dumps({"handle": p["handle"], "name": p["name"], "enforced": enforced,
                              "scope_in": len(p["scope"]["in"]), "scope_out": len(p["scope"]["out"]), "notes": notes}) + "\n")
        return 0
    out.write("loaded %s (%s): %d of %d targets are hosts the guard can open, %d out of scope\n" % (
        p["name"], p["handle"], enforced, len(p["scope"]["in"]), len(p["scope"]["out"])))
    out.write(re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "", "".join("  %s\n" % n for n in notes)))
    return 0
