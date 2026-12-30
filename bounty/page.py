"""`program page [H]` (CONTRACTS §2.4): everything saved about a program's page, with its date and what's missing.

Intigriti's API gives scope entries and rules only. Exclusions, known issues, FAQ, severity and activity are on
the web page alone, so the user pastes it: `p` in the app, or `pbpaste | host/bounty program page H --save`.
"""

import json
import os
import re
import sys

from bounty import findings, scope
from bounty.util import BountyError, human_only, iso, read_json, utcnow, write_json

MAX = 1024 * 1024
# the page's own headings, top to bottom; the last one shows that the whole page was copied
PARTS = ("Description", "Bounties", "Rules of engagement", "In scope", "Out of scope", "Severity assessment",
         "FAQ", "Activity")


def missing(text):
    lines = [re.sub(r"[#*:]", "", x).strip().lower() for x in text.splitlines()]
    # an excluded asset is labelled "Out of scope" as well: only the heading below "In scope" counts
    below = lines[lines.index("in scope"):] if "in scope" in lines else []
    return [p for p in PARTS if p.lower() not in (below if p == "Out of scope" else lines)]


def state(ws, profile):
    """{"saved_at", "missing", "outdated", "text"} of a program's pasted page; saved_at is None without one."""
    page = read_json(os.path.join(ws, "programs", profile["handle"], "page.json")) or {}
    text = page.get("text") or ""
    return {"saved_at": page.get("saved_at"), "missing": missing(text),
            "outdated": bool(text) and page.get("basis") != scope._versions(profile), "text": text}


def brief(ws, profile):
    """state() without the text; None for a manual target, which has no page."""
    return None if profile.get("platform") == "manual" else {k: v for k, v in state(ws, profile).items() if k != "text"}


def line(s):
    if not s["saved_at"]:
        return "page: NOT SAVED, so exclusions, known issues, FAQ and activity are unknown: paste it with p in Lab Tool"
    return "page: pasted %s%s%s" % (
        s["saved_at"], ", not in it: " + ", ".join(s["missing"]) if s["missing"] else ", complete",
        "; OLDER than the program's current scope or rules: paste it again" if s["outdated"] else "")


def _save(ws, profile, stdin, out):
    human_only("only you can save a program's page: paste it with p in Lab Tool, or run this yourself")
    if hasattr(stdin, "isatty") and stdin.isatty():
        out.write("paste the whole program page, then Ctrl-D\n")
    text = stdin.read(MAX + 1)
    if not text.strip() or len(text) > MAX:
        raise BountyError("usage", "that's more than 1 MB of text" if text.strip() else "no page text on stdin", 64)
    write_json(os.path.join(ws, "programs", profile["handle"], "page.json"),
               {"saved_at": iso(utcnow()), "basis": scope._versions(profile), "text": text})


def run(ws, handle=None, save=False, as_json=False, stdin=None, out=sys.stdout):
    h = findings.default_handle(handle)
    p = read_json(os.path.join(ws, "programs", h, "program.json"))
    if p is None or p.get("platform") == "manual":
        raise BountyError("usage", "%s is a manual target: it has no program page" % h if p else "no program %s" % h, 64)
    if save:
        _save(ws, p, stdin or sys.stdin, out)
    s = state(ws, p)
    if as_json:
        out.write(json.dumps(dict(s, handle=h)) + "\n")
        return 0
    if save:
        out.write(line(s) + "\n")
        return 0
    sc, rules = p.get("scope") or {}, p.get("rules") or {}
    parts = ["%s (%s)\n%s\n%s" % (p.get("name"), h, p.get("url") or "", line(s)),
             "== From the sync of %s: scope since %s, rules since %s" % (
                 p.get("synced_at"), sc.get("changed_at") or "unknown", rules.get("changed_at") or "unknown")]
    for k in ("in", "out"):
        parts += ["%-3s %s %s%s%s" % (k, e.get("type"), e.get("value"), " (%s)" % e["tier"] if e.get("tier") else "",
                                      "\n" + e["description"].strip() if e.get("description") else "")
                  for e in sc.get(k) or []]
    parts.append("Rules:\n" + (rules.get("text") or "none (detail: %s)" % p.get("detail")).strip())
    if s["text"]:
        parts.append("== Page pasted %s\n%s" % (s["saved_at"], s["text"].strip()))
    # the text is the program's own: no terminal escape codes from it
    out.write(re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", "\n\n".join(parts)) + "\n")
    return 0
