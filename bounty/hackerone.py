"""`program load LINK` for HackerOne (CONTRACTS §2.6, ADR 014): one program through HackerOne's Hacker API, when you ask.

The profile, the rules read from the page's sentences and the notes are Bugcrowd's (bugcrowd.py). HackerOne names each
asset's kind, and that decides first: only its web and network kinds can become a host, URL, wildcard or range.
"""

import base64
import os
import re
import sys

from bounty import bugcrowd, normalise
from bounty.config import load_ranking
from bounty.util import BountyError, human_only, iso, read_json, utcnow

TOKEN_ENV, USERNAME_ENV = "HACKERONE_TOKEN", "HACKERONE_USERNAME"
LINK = re.compile(r"^(?:https://)?(?:www\.)?hackerone\.com/([A-Za-z0-9][A-Za-z0-9_-]{0,99})(?:/[a-z_]+)?/?(?:[?#].*)?$")
_KINDS = dict(dict.fromkeys(("URL", "WILDCARD", "API", "CIDR", "IP_ADDRESS"), "web"), SOURCE_CODE="source",
              GOOGLE_PLAY_APP_ID="android", OTHER_APK="android", APPLE_STORE_APP_ID="ios", TESTFLIGHT="ios", OTHER_IPA="ios")
_SEVERITIES = ("low", "medium", "high", "critical")


class Client(bugcrowd.Client):
    platform, host, scheme = "HackerOne", "api.hackerone.com", "Basic "
    base = "https://api.hackerone.com/v1/hackers"
    interval = 1.25   # it allows 50 scope pages a minute

    def __init__(self, username, token, **kw):
        super().__init__(base64.b64encode(("%s:%s" % (username, token)).encode()).decode() if username and token else "", **kw)

    def scopes(self, api):
        """Every asset: by id, because page numbers end at 10,000, and until a page is empty, so none is missed."""
        rows, last = [], 0
        while True:
            page = self.read(api + "structured_scopes", dict({"page[size]": 100}, **({"filter[id__gt]": last} if last else {}))).get("data") or []
            if not page:
                return rows
            if int(page[-1]["id"]) <= last:
                raise BountyError("api", "HackerOne's scope list repeats itself: nothing saved", 3)
            rows, last = rows + page, int(page[-1]["id"])


def entries(rows):
    """(in, out) as scope entries. An exclusion that lists several addresses becomes one entry for each."""
    ins, outs = [], []
    for a in (r["attributes"] for r in rows):
        out = not a.get("eligible_for_submission")
        value, kind = (a.get("asset_identifier") or "").strip(), _KINDS.get((a.get("asset_type") or "").upper(), "closed")
        note = [a.get("instruction")]
        if not out and a.get("max_severity") not in (None, "critical"):
            note.insert(0, "Severity at most %s." % a["max_severity"])
        if not out and not a.get("eligible_for_bounty"):
            note.insert(0, "No bounty.")
        several = re.split(r"[,\s]+", value)
        for v in several if out and all("." in x for x in several) else [value]:
            (outs if out else ins).append(bugcrowd.entry({"value": v, "type": kind, "description": "\n".join(filter(None, note))}, out))
    return ins, outs


def _table(rows, currency):
    out = []
    for r in rows:
        pays = ["%s %s%s" % (s, "%s–" % normalise._num(r[s + "_minimum"]) if r.get(s + "_minimum") is not None else "", normalise._num(r[s]))
                for s in _SEVERITIES if r.get(s) is not None]
        out.append("%s: %s" % (r.get("name") or "All assets", "%s %s" % (", ".join(pays), currency) if pays else "no amounts"))
        out.append(r.get("description") or "")
    return "\n".join(filter(None, out))


def _pairs(rows, name, why):
    return "\n".join("%s: %s" % (r.get(name) or "", r.get(why) or "") if isinstance(r, dict) else str(r) for r in rows or [])


def _sections(*parts):
    """[(title or None, text)] as one text, without the empty ones."""
    return "\n\n".join(("# %s\n%s" % (title, text.strip()) if title else text.strip()) for title, text in parts if text and text.strip())


def profile(program, rows, exclusions, table, news, prev, fx, now):
    """(program.json, notes)"""
    a, prev, currency = program["attributes"], prev or {}, (program["attributes"].get("currency") or "usd").upper()
    ins, outs = entries(rows)
    page = _sections((None, a.get("introduction")), (None, a.get("policy")), ("Test accounts", a.get("credential_instructions")),
                     ("Not rewarded", _pairs(exclusions, "category", "details")),
                     ("Platform standards it doesn't follow", _pairs(a.get("platform_standards_exclusions"), "platform_standard", "justification")),
                     ("Exemplary standards it doesn't follow", _pairs(a.get("exemplary_standards_exclusions"), "exemplary_standard", "justification")))
    # rules hide in the assets' own notes too. An update's numbers are news, not rules: read, not parsed
    found, notes = bugcrowd.rules_from("\n".join([page] + list(dict.fromkeys(r["attributes"].get("instruction") or "" for r in rows))))
    notes += bugcrowd.scope_notes(ins, outs, a.get("name") or "")
    files = [f["attributes"] for f in ((program.get("relationships") or {}).get("attachments") or {}).get("data") or []]
    notes += ["CHECK, an attached file that may hold scope or rules, open it on HackerOne: " + (f.get("file_name") or "unnamed")
              for f in files if not (f.get("content_type") or "").startswith("image/")]
    if a.get("open_scope"):
        notes.append("CHECK, it also takes reports on assets it doesn't list (open scope): the guard opens only the listed ones")
    text = _sections((None, page), ("In scope, not opened by the guard", "\n".join(dict.fromkeys(e["value"] for e in ins if e["type"] == "other"))),
                     ("Rewards", _table(table, currency)),
                     ("Attached files (on HackerOne only, not read here)", "\n".join(f.get("file_name") or "unnamed" for f in files)),
                     ("Disclosure", a.get("disclosure_declaration")),
                     *[("Update %s: %s" % ((u.get("created_at") or "")[:10], u.get("title")), u.get("message") or "-") for u in news])
    top = [r[s] for r in table for s in _SEVERITIES if r.get(s)]
    low = [r.get(s + "_minimum") or r[s] for r in table for s in _SEVERITIES if r.get(s)]
    lo, hi = normalise._num(min(low)) if low else None, normalise._num(max(top)) if top else None
    changed = max((r["attributes"].get("updated_at") or "" for r in rows), default="") or None
    return {
        "schema": 1, "handle": "hackerone-" + normalise.slug(a["handle"]), "platform": "hackerone", "platform_id": program.get("id"),
        "name": a.get("name"), "url": "https://hackerone.com/" + a["handle"], "status": "open",
        "confidentiality": None, "industry": None, "detail": "ok", "synced_at": now, "first_seen_at": prev.get("first_seen_at") or now,
        "bounty": {"min": lo, "max": hi, "currency": currency if hi else None,
                   "min_eur": normalise.to_eur(lo, currency, fx), "max_eur": normalise.to_eur(hi, currency, fx)},
        "scope": {"version": None, "changed_at": changed, "in": ins, "out": outs},
        "rules": dict(found, version=None, changed_at=None, intigriti_me=False, safe_harbour=True if a.get("gold_standard_safe_harbor") else None,
                      ai_use=(prev.get("rules") or {}).get("ai_use") or "unknown", text=text),
        "legal_basis": "program",
    }, notes


def load(ws, link, as_json=False, out=sys.stdout, client=None, no_scanners=False):
    human_only("only you can load a program: use n in Lab Tool, or run this yourself")
    handle = LINK.match(link.strip())[1]
    client = client or Client(os.environ.get(USERNAME_ENV), os.environ.get(TOKEN_ENV))
    api = "/programs/%s" % handle
    program = client.read(api, missing={})
    program = program.get("data") or program
    if not program.get("attributes"):
        raise BountyError("usage", "HackerOne has no program %s that you can see" % handle, 64)
    a, api = program["attributes"], api + "/"
    path = os.path.join(ws, "programs", "hackerone-" + normalise.slug(a["handle"]), "program.json")
    prev = read_json(path)
    if a.get("submission_state") != "open":
        raise bugcrowd.closed(path, prev, "hackerone", a.get("name"), a.get("submission_state"))
    rows = client.scopes(api)
    exclusions = [x["attributes"] for x in client.read(api + "scope_exclusions", missing={}).get("data") or []]
    table = ((client.read(api + "bounty_table", missing={}).get("data") or {}).get("relationships") or {}).get("bounty_table_rows") or {}
    news = [x["attributes"] for x in client.read(api + "updates", {"page[size]": 10}, missing={}).get("data") or []]
    p, notes = profile(program, rows, exclusions, [r["attributes"] for r in table.get("data") or []], news, prev,
                       load_ranking(ws)["fx"], iso(utcnow()))
    return bugcrowd.store(ws, p, notes, as_json, out, no_scanners)
