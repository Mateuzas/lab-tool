"""`program page [H]` (CONTRACTS §2.4): everything saved about a program's page, with its date and what's missing.

Intigriti's API gives scope entries and rules only. Exclusions, known issues, FAQ, severity and activity are on
the web page alone, so the user saves it with `p` in the app: loaded (`--load`, public programs, one request without
a login) or pasted (`pbpaste | host/bounty program page H --save`). Bugcrowd's API has the whole page: `program load`
keeps it as the rules text (§2.5), so there is nothing to save.
"""

import datetime
import json
import os
import re
import sys
from html.parser import HTMLParser

from bounty import changes, findings, scope
from bounty.intigriti import USER_AGENT, _urllib_transport
from bounty.util import LOADED, BountyError, human_only, iso, read_json, utcnow, write_json

MAX = 1024 * 1024
# the page's own headings, top to bottom; the last one shows that the whole page was copied
PARTS = ("Description", "Bounties", "Rules of engagement", "In scope", "Out of scope", "Severity assessment",
         "FAQ", "Activity")


_NUMBERS = {"received": "submissions received", "accepted": "accepted submissions", "average_payout": "average payout"}
_CREATED = re.compile(r"^created a submission\n(\d\d?)/(\d\d?)$", re.M)
_EVENT = re.compile(r"^[a-z]+ a submission\n(\d\d?)/(\d\d?)$", re.M)


class _Text(HTMLParser):
    """The <main> element's text, a line per block, like a copied page."""
    SKIP = {"script", "style", "svg", "button", "dialog", "noscript"}
    INLINE = {"a", "abbr", "b", "code", "em", "i", "mark", "s", "small", "span", "strong", "sub", "sup", "u"}

    def __init__(self):
        super().__init__()
        self.main, self.skipped, self.out = 0, 0, []

    def _tag(self, tag, step):
        self.main += step * (tag == "main")
        self.skipped = max(0, self.skipped + step * (tag in self.SKIP))
        self.out.append("" if tag in self.INLINE else "\n")

    def handle_starttag(self, tag, attrs):
        self._tag(tag, 1)

    def handle_endtag(self, tag):
        self._tag(tag, -1)

    def handle_data(self, data):
        if self.main and not self.skipped:
            self.out.append(re.sub(r"\s+", " ", data))


def from_html(html):
    p = _Text()
    p.feed(html)
    text = "\n".join(" ".join(x.split()) for x in "".join(p.out).split("\n") if x.strip())
    # researchers' names say nothing about the program, and Intigriti's terms protect them
    text = re.sub(r"^Researchers\n.*?(?=^Overall stats$)", "", text, flags=re.M | re.S)
    return re.sub(r"^.+\n(?=[a-z]+ a submission$)", "", text, flags=re.M)


def stats(text, saved_at):
    """The page's own numbers, None where it has none. new_per_day covers the few newest events it lists."""
    out = {}
    for k, label in _NUMBERS.items():
        m = re.search(r"^%s\n(\S*\d\S*)$" % label, text, re.M | re.I)
        out[k] = m and (m[1] if k == "average_payout" else int(re.sub(r"\D", "", m[1])))
    out["new_per_day"] = None
    try:
        day = datetime.date(*map(int, saved_at[:10].split("-")))
        ages = [min((day - datetime.date(y, int(m), int(d))).days for y in (day.year, day.year - 1)   # no year on the page
                    if datetime.date(y, int(m), int(d)) <= day) for m, d in _EVENT.findall(text)]
        if ages:
            out["new_per_day"] = round(len(_CREATED.findall(text)) / (max(ages) + 1), 1)
    except (TypeError, ValueError):   # another date format
        pass
    return out


def missing(text):
    lines = [re.sub(r"[#*:]", "", x).strip().lower() for x in text.splitlines()]
    # an excluded asset is labelled "Out of scope" as well: only the heading below "In scope" counts
    below = lines[lines.index("in scope"):] if "in scope" in lines else []
    return [p for p in PARTS if p.lower() not in (below if p == "Out of scope" else lines)]


def state(ws, profile):
    """{"saved_at", "missing", "outdated", "text"} of a program's pasted page; saved_at is None without one."""
    if profile.get("platform") in LOADED:
        notes = {}   # one note often covers many exclusions
        for e in (profile.get("scope") or {}).get("out") or []:
            notes.setdefault((e.get("description") or "").strip(), []).append(e["value"])
        return {"saved_at": profile.get("synced_at"), "missing": [], "stats": stats("", None), "outdated": False,
                "text": "\n\n".join([(profile.get("rules") or {}).get("text") or ""]
                                    + ["# Out of scope: %s\n%s" % (", ".join(v), k) for k, v in notes.items()])}
    page = read_json(os.path.join(ws, "programs", profile["handle"], "page.json")) or {}
    text = page.get("text") or ""
    return {"saved_at": page.get("saved_at"), "missing": missing(text), "stats": stats(text, page.get("saved_at")),
            "outdated": bool(text) and page.get("basis") != scope._versions(profile), "text": text}


def brief(ws, profile):
    """state() without the text; None for a manual target, which has no page."""
    return None if profile.get("platform") == "manual" else {k: v for k, v in state(ws, profile).items() if k != "text"}


def line(s):
    if not s["saved_at"]:
        return "page: NOT SAVED, so exclusions, known issues, FAQ and activity are unknown: save it with p in Lab Tool"
    return "page: saved %s%s%s" % (
        s["saved_at"], ", not in it: " + ", ".join(s["missing"]) if s["missing"] else ", complete",
        "; OLDER than the program's current scope or rules: save it again" if s["outdated"] else "")


def _load(ws, profile):
    path = re.search(r"/programs/[^/?#&]+/[^/?#&]+/detail", profile.get("url") or "")
    if profile.get("confidentiality") != "public" or not path:
        raise BountyError("usage", "only a public program's page can be loaded: paste this one", 64)
    try:
        r = _urllib_transport("GET", "https://app.intigriti.com" + path[0],
                              {"User-Agent": USER_AGENT, "Accept": "text/html", "Accept-Language": "en-US"})
    except (OSError, ValueError) as e:
        raise BountyError("api", "couldn't load the page: network error (%s)" % type(e).__name__, 3)
    text = from_html(r.body.decode("utf-8", "replace")) if r.status == 200 else ""
    gone = missing(text)
    if "Description" in gone or "Rules of engagement" in gone:
        raise BountyError("api", "Intigriti didn't show the program (HTTP %d): paste the page instead" % r.status, 3)
    old = state(ws, profile)
    lost = [x for x in gone if x not in old["missing"]] if old["saved_at"] else []
    if lost:
        raise BountyError("api", "the loaded page has no %s, so the page you saved stays: paste a new one" % ", ".join(lost), 3)
    return text


def _save(ws, profile, load, stdin, out):
    human_only("only you can save a program's page: use p in Lab Tool, or run this yourself")
    if profile.get("platform") in LOADED:
        raise BountyError("usage", "%s's API has the whole page: load the program again (n in Lab Tool)" % LOADED[profile["platform"]], 64)
    if not load and hasattr(stdin, "isatty") and stdin.isatty():
        out.write("paste the whole program page, then Ctrl-D\n")
    text = _load(ws, profile) if load else stdin.read(MAX + 1)
    if not text.strip() or len(text) > MAX:
        raise BountyError("usage", "that's more than 1 MB of text" if text.strip() else "no page text on stdin", 64)
    write_json(os.path.join(ws, "programs", profile["handle"], "page.json"),
               {"saved_at": iso(utcnow()), "basis": scope._versions(profile), "text": text})


def run(ws, handle=None, save=False, as_json=False, stdin=None, out=sys.stdout, load=False):
    h = findings.default_handle(handle)
    p = read_json(os.path.join(ws, "programs", h, "program.json"))
    if p is None or p.get("platform") == "manual":
        raise BountyError("usage", "%s is a manual target: it has no program page" % h if p else "no program %s" % h, 64)
    if save or load:
        _save(ws, p, load, stdin or sys.stdin, out)
    s = dict(state(ws, p), **changes.openings(ws, p))
    if as_json:
        out.write(json.dumps(dict(s, handle=h)) + "\n")
        return 0
    if save or load:
        out.write(line(s) + "\n")
        return 0
    sc, rules = p.get("scope") or {}, p.get("rules") or {}
    parts = ["%s (%s)\n%s\nstatus at the last sync: %s%s%s\n%s" % (
                 p.get("name"), h, p.get("url") or "", s["status"],
                 " since " + s["status_since"] if s["status_since"] else "",
                 ", reopened %d× in 60 days" % s["openings"] if s["openings"] else "", line(s)),
             "== From the sync of %s: scope since %s, rules since %s" % (
                 p.get("synced_at"), sc.get("changed_at") or "unknown", rules.get("changed_at") or "unknown")]
    seen = set()
    for k in ("in", "out"):
        for e in sc.get(k) or []:
            note = (e.get("description") or "").strip()
            parts.append("%-3s %s %s%s%s" % (k, e.get("type"), e.get("value"), " (%s)" % e["tier"] if e.get("tier") else "",
                                             "\n" + ("(the same note as above)" if len(note) > 80 and note in seen else note) if note else ""))
            seen.add(note)
    parts.append("Rules:\n" + (rules.get("text") or "none (detail: %s)" % p.get("detail")).strip())
    if any(s["stats"].values()):
        parts.append("Numbers on the page: " + ", ".join("%s %s" % (k.replace("_", " "), v)
                                                         for k, v in s["stats"].items() if v is not None))
    if s["text"] and p.get("platform") not in LOADED:   # there it's the rules text above
        parts.append("== Page saved %s\n%s" % (s["saved_at"], s["text"].strip()))
    # the text is the program's own: no terminal escape codes from it
    out.write(re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", "\n\n".join(parts)) + "\n")
    return 0
